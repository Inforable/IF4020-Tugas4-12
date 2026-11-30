import type { AccountSession } from './accounts.js';
import type { ApiClient, Catalog, Discount, Product, TransactionRecord, TransactResponse } from './api.js';
import { recoverInteger, recoverMetadata, type RecoveredId, type RecoveredMetadata } from './crypto/recover.js';
import { readBalance, timed, type BalanceReading, type StepTiming } from './wallet.js';

export const MAX_QUANTITY = 1_000_000;

export interface MoneyReading {
  ciphertext: string;
  raw: number;
  rounded: number;
  cents: number;
}

export interface BillCheck {
  expected: number;
  deviation: number;
  withinTolerance: boolean;
}

export interface OrderInput {
  productId: string;
  discountCode: string;
  quantity: number;
}

export interface TransactResult {
  response: TransactResponse;
  product: Product;
  discount: Discount;
  quantity: number;
  quantityCiphertext: string;
  metadataCiphertext: string;
  bill: MoneyReading;
  check: BillCheck;
  balance: BalanceReading;
  steps: StepTiming[];
}

export interface TransactionRow {
  record: TransactionRecord;
  metadataRaw: number[];
  metadata: RecoveredMetadata;
  quantity: RecoveredId;
  product: Product | undefined;
  discount: Discount | undefined;
  bill: MoneyReading;
  check: BillCheck | undefined;
}

export interface HistoryResult {
  rows: TransactionRow[];
  totalBill: number;
  invalidCount: number;
  steps: StepTiming[];
}

const catalogCache = new WeakMap<ApiClient, Promise<Catalog>>();

export function loadCatalog(api: ApiClient): Promise<Catalog> {
  let pending = catalogCache.get(api);
  if (!pending) {
    pending = api.catalog().catch((error: unknown) => {
      catalogCache.delete(api);
      throw error;
    });
    catalogCache.set(api, pending);
  }
  return pending;
}

export function expectedBill(product: Pick<Product, 'unit_price'>, discount: Pick<Discount, 'rate' | 'fixed_cut'>, quantity: number): number {
  return product.unit_price * quantity * (1 - discount.rate) - discount.fixed_cut;
}

export function parseQuantity(input: string): number {
  const normalized = input.trim();
  if (!/^\d+$/.test(normalized)) throw new RangeError('Kuantitas harus bilangan bulat positif.');
  const quantity = Number(normalized);
  if (quantity < 1 || quantity > MAX_QUANTITY) {
    throw new RangeError(`Kuantitas harus di antara 1 dan ${MAX_QUANTITY.toLocaleString('id-ID')}.`);
  }
  return quantity;
}

function readMoney(session: AccountSession, ciphertext: string): MoneyReading {
  const raw = session.codec.decryptScalar(ciphertext);
  return { ciphertext, raw, rounded: Math.round(raw) || 0, cents: Math.round(raw * 100) / 100 || 0 };
}

function checkBill(raw: number, expected: number, tolerance: number): BillCheck {
  const deviation = Math.abs(raw - expected);
  return { expected, deviation, withinTolerance: deviation <= tolerance };
}

function resolveOrder(catalog: Catalog, order: OrderInput) {
  const product = catalog.products.find((p) => p.product_id === order.productId);
  if (!product) throw new RangeError(`Produk "${order.productId}" tidak ada di katalog.`);
  const discount = catalog.discounts.find((d) => d.discount_code === order.discountCode);
  if (!discount) throw new RangeError(`Kode diskon "${order.discountCode}" tidak ada di katalog.`);
  if (!Number.isInteger(order.quantity) || order.quantity < 1 || order.quantity > MAX_QUANTITY) {
    throw new RangeError(`Kuantitas harus bilangan bulat 1..${MAX_QUANTITY}.`);
  }
  return { product, discount };
}

export async function transact(
  session: AccountSession,
  api: ApiClient,
  catalog: Catalog,
  order: OrderInput,
): Promise<TransactResult> {
  const { product, discount } = resolveOrder(catalog, order);
  const { tolerances } = session.ctx.profile;
  const steps: StepTiming[] = [];

  const quantityCiphertext = await timed(steps, 'Enkripsi kuantitas', () => session.codec.encryptScalar(order.quantity));
  const metadataCiphertext = await timed(steps, 'Enkripsi metadata [produk, kuantitas, diskon]', () =>
    session.codec.encryptMetadata({
      productNumericId: product.numeric_id,
      quantity: order.quantity,
      discountNumericId: discount.numeric_id,
    }),
  );
  const response = await timed(steps, 'POST /api/transact', () =>
    api.transact({
      user_id: session.meta.user_id,
      product_id: product.product_id,
      discount_code: discount.discount_code,
      quantity_ciphertext_b64: quantityCiphertext,
      metadata_ciphertext_b64: metadataCiphertext,
    }),
  );
  const bill = await timed(steps, 'Dekripsi tagihan', () => readMoney(session, response.bill_ciphertext_b64));
  const balance = await timed(steps, 'Dekripsi saldo terbaru', () =>
    readBalance(session, response.balance_ciphertext_b64, tolerances),
  );

  return {
    response,
    product,
    discount,
    quantity: order.quantity,
    quantityCiphertext,
    metadataCiphertext,
    bill,
    check: checkBill(bill.raw, expectedBill(product, discount, order.quantity), tolerances.money_abs_tolerance),
    balance,
    steps,
  };
}

export function decodeTransaction(session: AccountSession, catalog: Catalog, record: TransactionRecord): TransactionRow {
  const { tolerances } = session.ctx.profile;
  const failures: string[] = [];
  const attempt = <T>(label: string, task: () => T, fallback: T): T => {
    try {
      return task();
    } catch (error) {
      failures.push(`${label} gagal didekripsi: ${error instanceof Error ? error.message : String(error)}`);
      return fallback;
    }
  };
  const bill = attempt('Tagihan', () => readMoney(session, record.bill_ciphertext_b64), {
    ciphertext: record.bill_ciphertext_b64,
    raw: Number.NaN,
    rounded: Number.NaN,
    cents: Number.NaN,
  });
  const metadataRaw = attempt('Metadata', () => session.codec.decryptVector(record.metadata_ciphertext_b64, 3), [
    Number.NaN,
    Number.NaN,
    Number.NaN,
  ]);
  const metadata = recoverMetadata(metadataRaw, catalog, tolerances.id_round_tolerance);
  if (failures.length) {
    metadata.issues.unshift(...failures);
    metadata.valid = false;
  }
  const quantity = recoverInteger(metadataRaw[1], tolerances.id_round_tolerance);
  if (quantity.value === null && Number.isFinite(metadataRaw[1])) {
    metadata.issues.push(`Kuantitas ${metadataRaw[1]} di luar toleransi pembulatan ±${tolerances.id_round_tolerance}`);
    metadata.valid = false;
  }
  const product = catalog.products.find((p) => p.product_id === metadata.productId);
  const discount = catalog.discounts.find((d) => d.discount_code === metadata.discountCode);
  const check =
    metadata.valid && product && discount && quantity.value !== null
      ? checkBill(bill.raw, expectedBill(product, discount, quantity.value), tolerances.money_abs_tolerance)
      : undefined;
  return { record, metadataRaw, metadata, quantity, product, discount, bill, check };
}

export async function getTransactions(session: AccountSession, api: ApiClient, catalog: Catalog): Promise<HistoryResult> {
  const steps: StepTiming[] = [];
  const response = await timed(steps, 'GET /api/get-transact', () => api.getTransact(session.meta.user_id));
  const rows = await timed(steps, `Dekripsi ${response.transactions.length} transaksi`, () =>
    response.transactions.map((record) => decodeTransaction(session, catalog, record)),
  );
  return {
    rows,
    totalBill: rows.reduce((sum, r) => (Number.isFinite(r.bill.raw) ? sum + r.bill.raw : sum), 0),
    invalidCount: rows.filter((r) => !r.metadata.valid).length,
    steps,
  };
}
