import type { DatabaseSync } from 'node:sqlite';
import { getAccount, type AccountRow } from '../db.js';
import { badRequest, notFound } from '../errors.js';
import type { Router } from '../http.js';
import { hasValidScale, isValidCiphertextShape, seal, withScope, type SEALContext } from '../seal.js';
import { asObject, assertEmptyQuery, base64Of, profileIdOf, queryUserIdOf, scaleBitsOf, userIdOf } from '../validate.js';

type Artifacts = Pick<AccountRow, 'ckks_params_b64' | 'public_key_b64' | 'relin_key_b64' | 'balance_ciphertext_b64' | 'scale_bits'>;

const invalidSeal = (msg: string) => badRequest('INVALID_SEAL_OBJECT', msg);

function validateArtifacts(a: Artifacts) {
  withScope((scope) => {
    const parms = scope.own(new seal.EncryptionParameters(seal.SchemeType.ckks));
    let context: SEALContext;
    try {
      parms.loadFromBase64(a.ckks_params_b64);
      if (parms.scheme() !== seal.SchemeType.ckks) throw new Error('not ckks');
      context = scope.own(new seal.SEALContext(parms, true, seal.SecLevelType.tc128));
      if (!context.parametersSet()) throw new Error('invalid parameters');
    } catch {
      throw invalidSeal("Invalid 'ckks_params_b64': not CKKS parameters valid at 128-bit security.");
    }
    const first = scope.own(context.firstContextData());
    if (!scope.own(first.qualifiers()).usingNTT) throw invalidSeal('Parameters must enable NTT.');
    if (first.chainIndex() < 2) throw invalidSeal('Parameters must support multiplicative depth >= 2.');

    const load = <T extends { loadFromBase64(c: SEALContext, b: string): void; delete(): void }>(obj: T, b64: string, field: string) => {
      scope.own(obj);
      try {
        obj.loadFromBase64(context, b64);
      } catch {
        throw invalidSeal(`Invalid '${field}': not valid for the provided parameters.`);
      }
      return obj;
    };
    load(new seal.PublicKey(), a.public_key_b64, 'public_key_b64');
    load(new seal.RelinKeys(), a.relin_key_b64, 'relin_key_b64');
    const balance = load(new seal.Ciphertext(), a.balance_ciphertext_b64, 'initial_balance_ciphertext_b64');
    if (!isValidCiphertextShape(balance)) {
      throw invalidSeal("Invalid 'initial_balance_ciphertext_b64': expected non-transparent size-2 ciphertext.");
    }

    const levelOf = (id: { values(): unknown }) => String(id.values());
    if (levelOf(scope.own(balance.parmsId())) !== levelOf(scope.own(context.firstParmsId()))) {
      throw invalidSeal("'initial_balance_ciphertext_b64' is not at the top level of the context.");
    }
    if (!hasValidScale(balance.scale(), a.scale_bits)) {
      throw invalidSeal("Ciphertext scale does not match 'scale_bits'.");
    }
  });
}

const alreadyActive = (userId: string) => badRequest('ACCOUNT_ALREADY_ACTIVE', `Account '${userId}' is already active.`);

export function registerAccount(route: Router, db: DatabaseSync) {
  route('POST', '/api/activate', async (req) => {
    assertEmptyQuery(req.query);
    const body = asObject(await req.json());
    const userId = userIdOf(body.user_id);
    const profileId = profileIdOf(body.profile_id);
    const artifacts: Artifacts = {
      scale_bits: scaleBitsOf(body.scale_bits),
      ckks_params_b64: base64Of(body.ckks_params_b64, 'ckks_params_b64'),
      public_key_b64: base64Of(body.public_key_b64, 'public_key_b64'),
      relin_key_b64: base64Of(body.relin_key_b64, 'relin_key_b64'),
      balance_ciphertext_b64: base64Of(body.initial_balance_ciphertext_b64, 'initial_balance_ciphertext_b64'),
    };

    if (getAccount(db, userId)) throw alreadyActive(userId);
    validateArtifacts(artifacts);

    const activatedAt = new Date().toISOString();
    try {
      db.prepare(
        `INSERT INTO accounts (user_id, profile_id, scale_bits, ckks_params_b64, public_key_b64, relin_key_b64, balance_ciphertext_b64, activated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ).run(
        userId,
        profileId,
        artifacts.scale_bits,
        artifacts.ckks_params_b64,
        artifacts.public_key_b64,
        artifacts.relin_key_b64,
        artifacts.balance_ciphertext_b64,
        activatedAt,
      );
    } catch (e) {
      if (e instanceof Error && /UNIQUE|PRIMARY KEY/i.test(e.message)) throw alreadyActive(userId);
      throw e;
    }
    return {
      status: 201,
      body: {
        status: 'activated',
        user_id: userId,
        profile_id: profileId,
        scale_bits: artifacts.scale_bits,
        balance_ciphertext_b64: artifacts.balance_ciphertext_b64,
        activated_at: activatedAt,
      },
    };
  });

  route('GET', '/api/check-balance', (req) => {
    const userId = queryUserIdOf(req.query);
    const account = getAccount(db, userId);
    if (!account) throw notFound('ACCOUNT_NOT_FOUND', `Account '${userId}' has not been activated.`);
    return {
      status: 200,
      body: { user_id: userId, scale_bits: account.scale_bits, balance_ciphertext_b64: account.balance_ciphertext_b64 },
    };
  });
}
