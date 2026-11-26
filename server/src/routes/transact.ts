import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { getAccount, listTransactions, recordTransaction, type AccountRow } from '../db.js';
import { ApiError, badRequest, notFound } from '../errors.js';
import type { Router } from '../http.js';
import { seal, withScope } from '../seal.js';
import { asObject, base64Of, discountCodeOf, productIdOf, userIdOf } from '../validate.js';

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

function isContextMismatchError(e: unknown): boolean {
  const msg = e && typeof e === 'object' && 'message' in e ? (e as { message: unknown }).message : e;
  const text = Array.isArray(msg) ? msg.join(' ') : String(msg);
  return text.includes('ciphertext data is invalid');
}

const hasValidScale = (scale: number, scaleBits: number) =>
  Number.isFinite(scale) && scale > 0 && Math.abs(Math.log2(scale) - scaleBits) < 1.0;

function evaluateTransact(
  account: AccountRow,
  product: Product,
  discount: Discount,
  quantityB64: string,
  metadataB64: string,
): { billB64: string; balanceB64: string; serverEvalMs: number } {
  return withScope((scope) => {
    const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.loadFromBase64(account.ckks_params_b64);
    const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));

    const publicKey = scope.own(new seal.PublicKey());
    publicKey.loadFromBase64(context, account.public_key_b64);
    const relinKeys = scope.own(new seal.RelinKeys());
    relinKeys.loadFromBase64(context, account.relin_key_b64);

    const cBalance = scope.own(new seal.Ciphertext());
    cBalance.loadFromBase64(context, account.balance_ciphertext_b64);
    const balParmsId = scope.own(cBalance.parmsId());
    const balData = context.getContextData(balParmsId);
    if (balData) scope.own(balData);
    if (!balData || !hasValidScale(cBalance.scale(), account.scale_bits)) {
      throw badRequest('CONTEXT_MISMATCH', 'Stored balance ciphertext does not match account CKKS context.');
    }
    const balIdx = balData.chainIndex();

    const loadCiphertext = (b64: string, field: string) => {
      const ct = scope.own(new seal.Ciphertext());
      try {
        ct.loadFromBase64(context, b64);
      } catch (e) {
        if (isContextMismatchError(e)) {
          throw badRequest('CONTEXT_MISMATCH', `'${field}' does not match the account CKKS context.`);
        }
        throw badRequest('INVALID_SEAL_OBJECT', `Invalid '${field}': failed to deserialize SEAL ciphertext.`);
      }
      if (ct.isTransparent() || ct.size() !== 2) {
        throw badRequest('INVALID_SEAL_OBJECT', `Invalid '${field}': expected non-transparent size-2 ciphertext.`);
      }
      const parmsId = scope.own(ct.parmsId());
      const data = context.getContextData(parmsId);
      if (data) scope.own(data);
      if (!data) {
        throw badRequest('CONTEXT_MISMATCH', `'${field}' parmsId is not valid for the account CKKS context.`);
      }
      if (!hasValidScale(ct.scale(), account.scale_bits)) {
        throw badRequest('CONTEXT_MISMATCH', `'${field}' scale does not match account 'scale_bits'.`);
      }
      return { ct, parmsId, chainIndex: data.chainIndex() };
    };

    const q = loadCiphertext(quantityB64, 'quantity_ciphertext_b64');
    if (q.chainIndex < 2) {
      throw badRequest('CONTEXT_MISMATCH', "'quantity_ciphertext_b64' requires multiplicative depth (chainIndex) >= 2.");
    }
    loadCiphertext(metadataB64, 'metadata_ciphertext_b64');

    const cQ = q.ct;
    const qParmsId = q.parmsId;
    const qIdx = q.chainIndex;

    const encoder = scope.own(new seal.CKKSEncoder(context));
    const encryptor = scope.own(new seal.Encryptor(context, publicKey));
    const evaluator = scope.own(new seal.Evaluator(context));
    const targetScale = 2 ** account.scale_bits;

    const encryptScalar = (val: number) => {
      const pt = scope.own(new seal.Plaintext());
      const ct = scope.own(new seal.Ciphertext());
      encoder.encode(Float64Array.from([val]), targetScale, pt);
      encryptor.encrypt(pt, ct);
      return ct;
    };

    const cBill = scope.own(new seal.Ciphertext());
    const cBalanceNew = scope.own(new seal.Ciphertext());
    let serverEvalMs: number;

    try {
      const t0 = performance.now();

      const cP = encryptScalar(product.unit_price);
      const cOneMinusD = encryptScalar(1 - discount.rate);
      const cK = encryptScalar(discount.fixed_cut);

      const pParmsId = scope.own(cP.parmsId());
      const pIdx = scope.own(context.getContextData(pParmsId)).chainIndex();
      if (pIdx > qIdx) {
        evaluator.cipherModSwitchToInplace(cP, qParmsId);
      }

      // Multiplication 1: c1 = c_p * c_q
      const c1 = scope.own(new seal.Ciphertext());
      evaluator.multiply(cP, cQ, c1);
      evaluator.relinearizeInplace(c1, relinKeys);
      evaluator.rescaleToNextInplace(c1);

      // Multiplication 2: c2 = c1 * c_(1-d)
      const c1ParmsId = scope.own(c1.parmsId());
      evaluator.cipherModSwitchToInplace(cOneMinusD, c1ParmsId);
      const c2 = scope.own(new seal.Ciphertext());
      evaluator.multiply(c1, cOneMinusD, c2);
      evaluator.relinearizeInplace(c2, relinKeys);
      evaluator.rescaleToNextInplace(c2);

      // Subtract fixed cut: c_bill = c2 - c_k
      const c2ParmsId = scope.own(c2.parmsId());
      evaluator.cipherModSwitchToInplace(cK, c2ParmsId);
      if (!hasValidScale(c2.scale(), account.scale_bits)) {
        throw badRequest('CONTEXT_MISMATCH', "Evaluated ciphertext scale drifted outside 'scale_bits' tolerance.");
      }
      c2.setScale(targetScale);
      cK.setScale(targetScale);
      evaluator.sub(c2, cK, cBill);

      // Subtract bill from balance: c_balance_new = c_balance - c_bill
      const billParmsId = scope.own(cBill.parmsId());
      const billIdx = scope.own(context.getContextData(billParmsId)).chainIndex();
      if (balIdx > billIdx) {
        evaluator.cipherModSwitchToInplace(cBalance, billParmsId);
      } else if (billIdx > balIdx) {
        evaluator.cipherModSwitchToInplace(cBill, balParmsId);
      }
      cBalance.setScale(targetScale);
      cBill.setScale(targetScale);
      evaluator.sub(cBalance, cBill, cBalanceNew);

      serverEvalMs = performance.now() - t0;
    } catch (e) {
      if (e instanceof ApiError) throw e;
      throw badRequest('CONTEXT_MISMATCH', 'Homomorphic evaluation failed for the account CKKS parameters.');
    }

    return {
      billB64: cBill.saveToBase64(seal.ComprModeType.zstd),
      balanceB64: cBalanceNew.saveToBase64(seal.ComprModeType.zstd),
      serverEvalMs,
    };
  });
}

export function registerTransact(route: Router, db: DatabaseSync) {
  route('POST', '/api/transact', async (req) => {
    const body = asObject(await req.json());
    const userId = userIdOf(body.user_id);
    const productId = productIdOf(body.product_id);
    const discountCode = discountCodeOf(body.discount_code);
    const quantityB64 = base64Of(body.quantity_ciphertext_b64, 'quantity_ciphertext_b64');
    const metadataB64 = base64Of(body.metadata_ciphertext_b64, 'metadata_ciphertext_b64');

    const account = getAccount(db, userId);
    if (!account) throw notFound('ACCOUNT_NOT_FOUND', `Account '${userId}' has not been activated.`);

    const product = PRODUCTS.get(productId);
    if (!product) throw badRequest('INVALID_PRODUCT', "Unknown 'product_id'.");
    const discount = DISCOUNTS.get(discountCode);
    if (!discount) throw badRequest('INVALID_DISCOUNT', "Unknown 'discount_code'.");

    const { billB64, balanceB64, serverEvalMs } = evaluateTransact(account, product, discount, quantityB64, metadataB64);

    const txId = `tx_${randomUUID().replace(/-/g, '')}`;
    const createdAt = new Date().toISOString();
    recordTransaction(
      db,
      {
        tx_id: txId,
        user_id: userId,
        metadata_ciphertext_b64: metadataB64,
        bill_ciphertext_b64: billB64,
        created_at: createdAt,
      },
      balanceB64,
    );

    return {
      status: 201,
      body: {
        tx_id: txId,
        user_id: userId,
        bill_ciphertext_b64: billB64,
        balance_ciphertext_b64: balanceB64,
        created_at: createdAt,
        server_eval_ms: serverEvalMs,
      },
    };
  });

  route('GET', '/api/get-transact', (req) => {
    const userId = userIdOf(req.query.get('user_id'));
    const account = getAccount(db, userId);
    if (!account) throw notFound('ACCOUNT_NOT_FOUND', `Account '${userId}' has not been activated.`);
    return {
      status: 200,
      body: {
        user_id: userId,
        transactions: listTransactions(db, userId),
      },
    };
  });
}
