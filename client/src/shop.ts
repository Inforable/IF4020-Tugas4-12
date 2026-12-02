import type { AccountSession } from './accounts.js';
import type { ApiClient, Catalog, Discount, Product, SimdBatchResponse, TransactionRecord, TransactResponse } from './api.js';
import type { CkksProfile } from './crypto/types.js';
import { recoverInteger, recoverMetadata, type RecoveredId, type RecoveredMetadata } from './crypto/recover.js';
import { readBalance, timed, type BalanceReading, type StepTiming } from './wallet.js';

export const MAX_QUANTITY = 1_000_000;
export const SIMD_PADDING_PREVIEW = 4;
export const HEADROOM_SAFETY = 0.9;

export interface MoneyValue {
  raw: number;
  rounded: number;
  cents: number;
}

export interface MoneyReading extends MoneyValue {
  ciphertext: string;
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

export interface BatchSlot {
  index: number;
  product: Product;
  discount: Discount;
  quantity: number;
  bill: MoneyValue;
  check: BillCheck;
}

export interface BatchHeadroom {
  sumAbs: number;
  limit: number;
  ratio: number;
  fits: boolean;
}

export class HeadroomError extends RangeError {
  constructor(readonly headroom: BatchHeadroom) {
    super(
      `Total tagihan batch ≈ ${Math.round(headroom.sumAbs).toLocaleString('id-ID')} melebihi batas aman ${Math.round(headroom.limit).toLocaleString('id-ID')} untuk modulus yang tersisa setelah dua perkalian; hasil dekripsi setiap slot akan bergeser (modular wrap).`,
    );
    this.name = 'HeadroomError';
  }
}

export interface SimdBatchResult {
  response: SimdBatchResponse;
  headroom: BatchHeadroom;
  quantitiesCiphertext: string;
  slots: BatchSlot[];
  padding: number[];
  totalBill: number;
  expectedTotal: number;
  mismatchCount: number;
  steps: StepTiming[];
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

function toMoney(raw: number): MoneyValue {
  return { raw, rounded: Math.round(raw) || 0, cents: Math.round(raw * 100) / 100 || 0 };
}

function readMoney(session: AccountSession, ciphertext: string): MoneyReading {
  return { ciphertext, ...toMoney(session.codec.decryptScalar(ciphertext)) };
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

export const BILL_MULT_DEPTH = 2;

export function billModulusBits(profile: Pick<CkksProfile, 'coeff_modulus_bits'>): number {
  const dataPrimes = profile.coeff_modulus_bits.slice(0, -1);
  return dataPrimes.slice(0, Math.max(1, dataPrimes.length - BILL_MULT_DEPTH)).reduce((sum, bits) => sum + bits, 0);
}

export function batchHeadroom(
  profile: Pick<CkksProfile, 'coeff_modulus_bits' | 'scale_bits'>,
  slotCount: number,
  bills: readonly number[],
): BatchHeadroom {
  const sumAbs = bills.reduce((sum, bill) => sum + Math.abs(bill), 0);
  const limit = slotCount * 2 ** (billModulusBits(profile) - profile.scale_bits - 1) * HEADROOM_SAFETY;
  return { sumAbs, limit, ratio: sumAbs / limit, fits: sumAbs <= limit };
}

export async function simdBatch(
  session: AccountSession,
  api: ApiClient,
  catalog: Catalog,
  orders: OrderInput[],
  options: { allowOverflow?: boolean } = {},
): Promise<SimdBatchResult> {
  const capacity = session.ctx.slotCount;
  if (orders.length === 0 || orders.length > capacity) {
    throw new RangeError(`Jumlah item batch harus 1..${capacity} (N/2 slot), diterima ${orders.length}.`);
  }
  const resolved = orders.map((order, index) => {
    try {
      return { ...resolveOrder(catalog, order), quantity: order.quantity };
    } catch (error) {
      throw new RangeError(`Item ${index + 1}: ${error instanceof Error ? error.message : String(error)}`);
    }
  });
  const { tolerances } = session.ctx.profile;
  const headroom = batchHeadroom(
    { coeff_modulus_bits: session.ctx.profile.coeff_modulus_bits, scale_bits: session.meta.scale_bits },
    capacity,
    resolved.map((r) => expectedBill(r.product, r.discount, r.quantity)),
  );
  if (!headroom.fits && !options.allowOverflow) throw new HeadroomError(headroom);
  const steps: StepTiming[] = [];

  const quantitiesCiphertext = await timed(steps, `Packing & enkripsi ${orders.length} kuantitas ke satu ciphertext`, () =>
    session.codec.encryptVector(resolved.map((r) => r.quantity)),
  );
  const response = await timed(steps, 'POST /api/simd/transact-batch', () =>
    api.simdTransactBatch({
      user_id: session.meta.user_id,
      items: resolved.map((r) => ({ product_id: r.product.product_id, discount_code: r.discount.discount_code })),
      quantities_ciphertext_b64: quantitiesCiphertext,
    }),
  );
  if (response.batch_size !== resolved.length) {
    throw new RangeError(`Server melaporkan batch_size ${response.batch_size}, padahal dikirim ${resolved.length} item.`);
  }
  const peek = Math.min(response.slot_capacity, capacity, response.batch_size + SIMD_PADDING_PREVIEW);
  const decoded = await timed(steps, `Dekripsi ${response.batch_size} slot tagihan`, () =>
    session.codec.decryptVector(response.bills_ciphertext_b64, peek),
  );

  const slots = resolved.map((r, index) => {
    const bill = toMoney(decoded[index]);
    return {
      index,
      product: r.product,
      discount: r.discount,
      quantity: r.quantity,
      bill,
      check: checkBill(bill.raw, expectedBill(r.product, r.discount, r.quantity), tolerances.money_abs_tolerance),
    };
  });

  return {
    response,
    headroom,
    quantitiesCiphertext,
    slots,
    padding: decoded.slice(response.batch_size),
    totalBill: slots.reduce((sum, s) => sum + s.bill.raw, 0),
    expectedTotal: slots.reduce((sum, s) => sum + s.check.expected, 0),
    mismatchCount: slots.filter((s) => !s.check.withinTolerance).length,
    steps,
  };
}

export function randomOrders(catalog: Catalog, count: number, maxQuantity = 10, random: () => number = Math.random): OrderInput[] {
  const pick = <T>(list: readonly T[]) => list[Math.floor(random() * list.length)];
  return Array.from({ length: count }, () => ({
    productId: pick(catalog.products).product_id,
    discountCode: pick(catalog.discounts).discount_code,
    quantity: 1 + Math.floor(random() * maxQuantity),
  }));
}
