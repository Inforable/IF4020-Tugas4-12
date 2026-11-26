import type { DatabaseSync } from 'node:sqlite';
import { getAccount, updateBalance, type AccountRow } from '../db.js';
import { badRequest, notFound } from '../errors.js';
import type { Router } from '../http.js';
import { hasValidScale, isValidCiphertextShape, loadAccountCiphertext, seal, withEvalGuard, withScope } from '../seal.js';
import { asObject, assertEmptyQuery, base64Of, userIdOf } from '../validate.js';

function evaluateTopup(account: AccountRow, amountB64: string): { balanceB64: string; serverEvalMs: number } {
  return withScope((scope) => {
    const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    parms.loadFromBase64(account.ckks_params_b64);
    const context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));

    const cBalance = scope.own(new seal.Ciphertext());
    cBalance.loadFromBase64(context, account.balance_ciphertext_b64);
    const balParmsId = scope.own(cBalance.parmsId());
    const balData = context.getContextData(balParmsId);
    if (balData) scope.own(balData);
    if (!balData || !isValidCiphertextShape(cBalance) || !hasValidScale(cBalance.scale(), account.scale_bits)) {
      throw badRequest('CONTEXT_MISMATCH', 'Stored balance ciphertext does not match account CKKS context.');
    }
    const balIdx = balData.chainIndex();

    const { ct: cAmount, parmsId: amtParmsId, chainIndex: amtIdx } = loadAccountCiphertext(
      scope,
      context,
      account.scale_bits,
      amountB64,
      'amount_ciphertext_b64',
    );

    const evaluator = scope.own(new seal.Evaluator(context));
    const cResult = scope.own(new seal.Ciphertext());
    const targetScale = 2 ** account.scale_bits;

    const serverEvalMs = withEvalGuard('Homomorphic addition failed for the account CKKS parameters.', () => {
      const t0 = performance.now();
      if (balIdx > amtIdx) {
        evaluator.cipherModSwitchToInplace(cBalance, amtParmsId);
      } else if (amtIdx > balIdx) {
        evaluator.cipherModSwitchToInplace(cAmount, balParmsId);
      }
      cBalance.setScale(targetScale);
      cAmount.setScale(targetScale);
      evaluator.add(cBalance, cAmount, cResult);
      return performance.now() - t0;
    });

    return {
      balanceB64: cResult.saveToBase64(seal.ComprModeType.zstd),
      serverEvalMs,
    };
  });
}

export function registerTopup(route: Router, db: DatabaseSync) {
  route('POST', '/api/topup', async (req) => {
    assertEmptyQuery(req.query);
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
