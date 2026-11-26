import { readFileSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { getAccount, type AccountRow } from '../db.js';
import { badRequest, notFound } from '../errors.js';
import type { Router } from '../http.js';
import { hasValidScale, loadAccountCiphertext, seal, withEvalGuard, withScope } from '../seal.js';
import { asObject, assertEmptyQuery, base64Of, discountCodeOf, productIdOf, userIdOf } from '../validate.js';

interface Product {
  product_id: string;
  unit_price: number;
}
interface Discount {
  discount_code: string;
  rate: number;
  fixed_cut: number;
}

const rawCatalog = JSON.parse(readFileSync(fileURLToPath(new URL('../../../data/catalog.json', import.meta.url)), 'utf8')) as {
  products: Product[];
  discounts: Discount[];
};
const PRODUCTS = new Map(rawCatalog.products.map((p) => [p.product_id, p]));
const DISCOUNTS = new Map(rawCatalog.discounts.map((d) => [d.discount_code, d]));

function evaluateSimdBatch(
  account: AccountRow,
  rawItems: unknown[],
  quantitiesB64: string,
): { billsB64: string; batchSize: number; slotCapacity: number; serverEvalMs: number } {
  return withScope((scope) => {
    const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.loadFromBase64(account.ckks_params_b64);
    const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
    const encoder = scope.own(new seal.CKKSEncoder(context));
    const slotCapacity = encoder.slotCount();

    if (rawItems.length === 0 || rawItems.length > slotCapacity) {
      throw badRequest('BATCH_CAPACITY_EXCEEDED', `Batch size must be between 1 and ${slotCapacity}.`);
    }

    const parsed = rawItems.map((raw) => {
      const itemObj = asObject(raw);
      return {
        productId: productIdOf(itemObj.product_id),
        discountCode: discountCodeOf(itemObj.discount_code),
      };
    });

    const items = parsed.map(({ productId, discountCode }) => {
      const product = PRODUCTS.get(productId);
      if (!product) throw badRequest('INVALID_PRODUCT', "Unknown 'product_id'.");
      const discount = DISCOUNTS.get(discountCode);
      if (!discount) throw badRequest('INVALID_DISCOUNT', "Unknown 'discount_code'.");
      return { product, discount };
    });

    const q = loadAccountCiphertext(scope, context, account.scale_bits, quantitiesB64, 'quantities_ciphertext_b64');
    if (q.chainIndex < 2) {
      throw badRequest('CONTEXT_MISMATCH', "'quantities_ciphertext_b64' requires multiplicative depth (chainIndex) >= 2.");
    }

    const publicKey = scope.own(new seal.PublicKey());
    publicKey.loadFromBase64(context, account.public_key_b64);
    const relinKeys = scope.own(new seal.RelinKeys());
    relinKeys.loadFromBase64(context, account.relin_key_b64);

    const encryptor = scope.own(new seal.Encryptor(context, publicKey));
    const evaluator = scope.own(new seal.Evaluator(context));
    const targetScale = 2 ** account.scale_bits;

    const vecP = new Float64Array(slotCapacity);
    const vecOneMinusD = new Float64Array(slotCapacity);
    const vecK = new Float64Array(slotCapacity);
    for (let i = 0; i < items.length; i++) {
      vecP[i] = items[i].product.unit_price;
      vecOneMinusD[i] = 1 - items[i].discount.rate;
      vecK[i] = items[i].discount.fixed_cut;
    }

    const encryptPacked = (values: Float64Array) => {
      const pt = scope.own(new seal.Plaintext());
      const ct = scope.own(new seal.Ciphertext());
      encoder.encode(values, targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const cBills = scope.own(new seal.Ciphertext());

    const serverEvalMs = withEvalGuard('Homomorphic batch evaluation failed for the account CKKS parameters.', () => {
      const t0 = performance.now();

      const cP = encryptPacked(vecP);
      const cOneMinusD = encryptPacked(vecOneMinusD);
      const cK = encryptPacked(vecK);

      const pParmsId = scope.own(cP.parmsId());
      const pIdx = scope.own(context.getContextData(pParmsId)).chainIndex();
      if (pIdx > q.chainIndex) {
        evaluator.cipherModSwitchToInplace(cP, q.parmsId);
      }

      // Multiplication 1: c1 = P (x) Q
      const c1 = scope.own(new seal.Ciphertext());
      evaluator.multiply(cP, q.ct, c1);
      evaluator.relinearizeInplace(c1, relinKeys);
      evaluator.rescaleToNextInplace(c1);

      // Multiplication 2: c2 = c1 (x) OneMinusD
      const c1ParmsId = scope.own(c1.parmsId());
      evaluator.cipherModSwitchToInplace(cOneMinusD, c1ParmsId);
      const c2 = scope.own(new seal.Ciphertext());
      evaluator.multiply(c1, cOneMinusD, c2);
      evaluator.relinearizeInplace(c2, relinKeys);
      evaluator.rescaleToNextInplace(c2);

      // Subtract fixed cut vector: Bills = c2 (-) K
      const c2ParmsId = scope.own(c2.parmsId());
      evaluator.cipherModSwitchToInplace(cK, c2ParmsId);
      if (!hasValidScale(c2.scale(), account.scale_bits)) {
        throw badRequest('CONTEXT_MISMATCH', "Evaluated ciphertext scale drifted outside 'scale_bits' tolerance.");
      }
      c2.setScale(targetScale);
      cK.setScale(targetScale);
      evaluator.sub(c2, cK, cBills);

      return performance.now() - t0;
    });

    return {
      billsB64: cBills.saveToBase64(seal.ComprModeType.zstd),
      batchSize: items.length,
      slotCapacity,
      serverEvalMs,
    };
  });
}

export function registerSimd(route: Router, db: DatabaseSync) {
  route('POST', '/api/simd/transact-batch', async (req) => {
    assertEmptyQuery(req.query);
    const body = asObject(await req.json());
    const userId = userIdOf(body.user_id);
    if (!Array.isArray(body.items)) {
      throw badRequest('VALIDATION_ERROR', "Missing or invalid 'items': expected array.");
    }
    const quantitiesB64 = base64Of(body.quantities_ciphertext_b64, 'quantities_ciphertext_b64');

    const account = getAccount(db, userId);
    if (!account) throw notFound('ACCOUNT_NOT_FOUND', `Account '${userId}' has not been activated.`);
    if (body.items.length === 0) {
      throw badRequest('BATCH_CAPACITY_EXCEEDED', 'Batch size must be at least 1.');
    }

    const { billsB64, batchSize, slotCapacity, serverEvalMs } = evaluateSimdBatch(account, body.items, quantitiesB64);

    return {
      status: 200,
      body: {
        user_id: userId,
        batch_size: batchSize,
        slot_capacity: slotCapacity,
        bills_ciphertext_b64: billsB64,
        server_eval_ms: serverEvalMs,
      },
    };
  });
}
