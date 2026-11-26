import type { DatabaseSync } from 'node:sqlite';
import { getAccount, updateBalance, type AccountRow } from '../db.js';
import { badRequest, notFound } from '../errors.js';
import type { Router } from '../http.js';
import { seal, withScope } from '../seal.js';
import { asObject, base64Of, userIdOf } from '../validate.js';

function isContextMismatchError(e: unknown): boolean {
  const msg = e && typeof e === 'object' && 'message' in e ? (e as { message: unknown }).message : e;
  const text = Array.isArray(msg) ? msg.join(' ') : String(msg);
  return text.includes('ciphertext data is invalid');
}

const hasValidScale = (scale: number, scaleBits: number) =>
  Number.isFinite(scale) && scale > 0 && Math.abs(Math.log2(scale) - scaleBits) < 1.0;

function evaluateTopup(account: AccountRow, amountB64: string): { balanceB64: string; serverEvalMs: number } {
  return withScope((scope) => {
    const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.loadFromBase64(account.ckks_params_b64);
    const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));

    const cBalance = scope.own(new seal.Ciphertext());
    cBalance.loadFromBase64(context, account.balance_ciphertext_b64);

    const cAmount = scope.own(new seal.Ciphertext());
    try {
      cAmount.loadFromBase64(context, amountB64);
    } catch (e) {
      if (isContextMismatchError(e)) {
        throw badRequest('CONTEXT_MISMATCH', "'amount_ciphertext_b64' does not match the account CKKS context.");
      }
      throw badRequest('INVALID_SEAL_OBJECT', "Invalid 'amount_ciphertext_b64': failed to deserialize SEAL ciphertext.");
    }

    const balParmsId = scope.own(cBalance.parmsId());
    const amtParmsId = scope.own(cAmount.parmsId());
    const balData = context.getContextData(balParmsId);
    if (balData) scope.own(balData);
    const amtData = context.getContextData(amtParmsId);
    if (amtData) scope.own(amtData);
    if (!balData || !amtData) {
      throw badRequest('CONTEXT_MISMATCH', 'Ciphertext parmsId is not valid for the account CKKS context.');
    }
    const balIdx = balData.chainIndex();
    const amtIdx = amtData.chainIndex();

    if (!hasValidScale(cBalance.scale(), account.scale_bits) || !hasValidScale(cAmount.scale(), account.scale_bits)) {
      throw badRequest('CONTEXT_MISMATCH', "Ciphertext scale does not match account 'scale_bits'.");
    }

    const evaluator = scope.own(new seal.Evaluator(context));
    const cResult = scope.own(new seal.Ciphertext());
    const targetScale = 2 ** account.scale_bits;

    const t0 = performance.now();
    if (balIdx > amtIdx) {
      evaluator.cipherModSwitchToInplace(cBalance, amtParmsId);
    } else if (amtIdx > balIdx) {
      evaluator.cipherModSwitchToInplace(cAmount, balParmsId);
    }
    cBalance.setScale(targetScale);
    cAmount.setScale(targetScale);
    evaluator.add(cBalance, cAmount, cResult);
    const serverEvalMs = performance.now() - t0;

    return {
      balanceB64: cResult.saveToBase64(seal.ComprModeType.zstd),
      serverEvalMs,
    };
  });
}

export function registerTopup(route: Router, db: DatabaseSync) {
  route('POST', '/api/topup', async (req) => {
    const body = asObject(await req.json());
    const userId = userIdOf(body.user_id);
    const amountB64 = base64Of(body.amount_ciphertext_b64, 'amount_ciphertext_b64');

    const account = getAccount(db, userId);
    if (!account) throw notFound('ACCOUNT_NOT_FOUND', `Account '${userId}' has not been activated.`);

    const { balanceB64, serverEvalMs } = evaluateTopup(account, amountB64);
    updateBalance(db, userId, balanceB64);

    return {
      status: 200,
      body: {
        user_id: userId,
        balance_ciphertext_b64: balanceB64,
        server_eval_ms: serverEvalMs,
      },
    };
  });
}
