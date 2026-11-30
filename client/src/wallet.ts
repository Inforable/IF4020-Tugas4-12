import type { AccountManager, AccountSession } from './accounts.js';
import type { ActivateResponse, ApiClient, CheckBalanceResponse, TopupResponse } from './api.js';
import { exportPublicArtifacts } from './crypto/keys.js';
import { isNegativeBalance } from './crypto/recover.js';
import type { CkksTolerances } from './crypto/types.js';

export interface StepTiming {
  label: string;
  ms: number;
}

export interface BalanceReading {
  ciphertext: string;
  raw: number;
  rounded: number;
  cents: number;
  nearZero: boolean;
  negative: boolean;
}

export interface ActivationResult {
  response: ActivateResponse;
  sentCiphertext: string;
  balance: BalanceReading;
  reusedLocalKeys: boolean;
  steps: StepTiming[];
}

export interface CheckBalanceResult {
  response: CheckBalanceResponse;
  balance: BalanceReading;
  steps: StepTiming[];
}

export interface TopupResult {
  response: TopupResponse;
  amount: number;
  sentCiphertext: string;
  balance: BalanceReading;
  steps: StepTiming[];
}

export function readBalance(
  session: AccountSession,
  ciphertext: string,
  tolerances: Pick<CkksTolerances, 'money_abs_tolerance' | 'negative_balance_threshold'>,
): BalanceReading {
  const raw = session.codec.decryptScalar(ciphertext);
  return {
    ciphertext,
    raw,
    rounded: Math.round(raw) || 0,
    cents: Math.round(raw * 100) / 100 || 0,
    nearZero: Math.abs(raw) <= tolerances.money_abs_tolerance,
    negative: isNegativeBalance(raw, tolerances),
  };
}

export function parseAmount(input: string): number {
  const normalized = input.trim().replace(/\s/g, '').replace(',', '.');
  if (!/^\d+(\.\d+)?$/.test(normalized)) {
    throw new RangeError('Nominal harus berupa angka positif, misalnya 50000 atau 12500.75.');
  }
  const amount = Number(normalized);
  if (!Number.isFinite(amount) || amount <= 0) throw new RangeError('Nominal harus lebih besar dari 0.');
  return amount;
}

export async function timed<T>(steps: StepTiming[], label: string, task: () => T | Promise<T>): Promise<T> {
  const started = performance.now();
  const result = await task();
  steps.push({ label, ms: performance.now() - started });
  return result;
}

export async function activateAccount(
  manager: AccountManager,
  api: ApiClient,
  userId: string,
  profileId: string,
): Promise<ActivationResult> {
  const steps: StepTiming[] = [];
  const existing = await manager.find(userId);
  const bundle =
    existing ?? (await timed(steps, `Membangkitkan kunci (${profileId})`, () => manager.draft(userId, profileId)));
  const session = await timed(steps, 'Memuat & memverifikasi kunci', () => manager.open(bundle));

  try {
    const artifacts = exportPublicArtifacts(session.ctx, session.keys);
    const sentCiphertext = await timed(steps, 'Enkripsi saldo awal 0', () => session.codec.encryptScalar(0));
    const response = await timed(steps, 'POST /api/activate', () =>
      api.activate({
        user_id: bundle.meta.user_id,
        profile_id: bundle.meta.profile_id,
        scale_bits: bundle.meta.scale_bits,
        ...artifacts,
        initial_balance_ciphertext_b64: sentCiphertext,
      }),
    );
    if (!existing) await timed(steps, 'Menyimpan kunci di perangkat', () => manager.save(bundle));
    await manager.use(session);
    const balance = await timed(steps, 'Dekripsi saldo awal', () =>
      readBalance(session, response.balance_ciphertext_b64, session.ctx.profile.tolerances),
    );
    return { response, sentCiphertext, balance, reusedLocalKeys: Boolean(existing), steps };
  } catch (error) {
    if (manager.current !== session) session.dispose();
    throw error;
  }
}

export async function checkBalance(session: AccountSession, api: ApiClient): Promise<CheckBalanceResult> {
  const steps: StepTiming[] = [];
  const response = await timed(steps, 'GET /api/check-balance', () => api.checkBalance(session.meta.user_id));
  const balance = await timed(steps, 'Dekripsi saldo', () =>
    readBalance(session, response.balance_ciphertext_b64, session.ctx.profile.tolerances),
  );
  return { response, balance, steps };
}

export async function topup(session: AccountSession, api: ApiClient, amount: number): Promise<TopupResult> {
  if (!Number.isFinite(amount) || amount <= 0) throw new RangeError('Nominal topup harus lebih besar dari 0.');
  const steps: StepTiming[] = [];
  const sentCiphertext = await timed(steps, 'Enkripsi nominal', () => session.codec.encryptScalar(amount));
  const response = await timed(steps, 'POST /api/topup', () =>
    api.topup({ user_id: session.meta.user_id, amount_ciphertext_b64: sentCiphertext }),
  );
  const balance = await timed(steps, 'Dekripsi saldo baru', () =>
    readBalance(session, response.balance_ciphertext_b64, session.ctx.profile.tolerances),
  );
  return { response, amount, sentCiphertext, balance, steps };
}
