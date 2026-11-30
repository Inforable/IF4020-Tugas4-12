export interface Product {
  product_id: string;
  numeric_id: number;
  name: string;
  unit_price: number;
  description: string;
}

export interface Discount {
  discount_code: string;
  numeric_id: number;
  rate: number;
  fixed_cut: number;
  description: string;
}

export interface Catalog {
  schema_version: string;
  currency: string;
  metadata_vector_layout: string[];
  products: Product[];
  discounts: Discount[];
}

export interface ActivateRequest {
  user_id: string;
  profile_id: string;
  scale_bits: number;
  ckks_params_b64: string;
  public_key_b64: string;
  relin_key_b64: string;
  initial_balance_ciphertext_b64: string;
}

export interface ActivateResponse {
  status: string;
  user_id: string;
  profile_id: string;
  scale_bits: number;
  balance_ciphertext_b64: string;
  activated_at: string;
}

export interface CheckBalanceResponse {
  user_id: string;
  scale_bits: number;
  balance_ciphertext_b64: string;
}

export interface TopupRequest {
  user_id: string;
  amount_ciphertext_b64: string;
}

export interface TopupResponse {
  user_id: string;
  balance_ciphertext_b64: string;
  server_eval_ms: number;
}

export interface TransactRequest {
  user_id: string;
  product_id: string;
  discount_code?: string | null;
  quantity_ciphertext_b64: string;
  metadata_ciphertext_b64: string;
}

export interface TransactResponse {
  tx_id: string;
  user_id: string;
  bill_ciphertext_b64: string;
  balance_ciphertext_b64: string;
  created_at: string;
  server_eval_ms: number;
}

export interface TransactionRecord {
  tx_id: string;
  metadata_ciphertext_b64: string;
  bill_ciphertext_b64: string;
  created_at: string;
}

export interface GetTransactResponse {
  user_id: string;
  transactions: TransactionRecord[];
}

export interface SimdBatchRequest {
  user_id: string;
  items: { product_id: string; discount_code?: string | null }[];
  quantities_ciphertext_b64: string;
}

export interface SimdBatchResponse {
  user_id: string;
  batch_size: number;
  slot_capacity: number;
  bills_ciphertext_b64: string;
  server_eval_ms: number;
}

export interface ApiExchange {
  method: 'GET' | 'POST';
  path: string;
  status: number;
  durationMs: number;
  at: string;
  request?: unknown;
  response: unknown;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export const CIPHERTEXT_PREVIEW_CHARS = 48;

export function previewCiphertext(b64: string, chars = CIPHERTEXT_PREVIEW_CHARS): string {
  return b64.length <= chars ? b64 : `${b64.slice(0, chars)}… (${b64.length} karakter)`;
}

export function redactCiphertexts(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactCiphertexts);
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, v]) => [
      key,
      key.endsWith('_b64') && typeof v === 'string' ? previewCiphertext(v) : redactCiphertexts(v),
    ]),
  );
}

export type ExchangeListener = (exchange: ApiExchange) => void;

export class ApiClient {
  private listeners = new Set<ExchangeListener>();
  private last: ApiExchange | undefined;

  constructor(
    readonly baseUrl: string,
    private readonly fetchImpl: typeof fetch = (...args) => globalThis.fetch(...args),
  ) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
  }

  get lastExchange(): ApiExchange | undefined {
    return this.last;
  }

  onExchange(listener: ExchangeListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  health() {
    return this.request<{ status: string }>('GET', '/api/health');
  }

  catalog() {
    return this.request<Catalog>('GET', '/api/catalog');
  }

  activate(body: ActivateRequest) {
    return this.request<ActivateResponse>('POST', '/api/activate', body);
  }

  checkBalance(userId: string) {
    return this.request<CheckBalanceResponse>('GET', `/api/check-balance?user_id=${encodeURIComponent(userId)}`);
  }

  topup(body: TopupRequest) {
    return this.request<TopupResponse>('POST', '/api/topup', body);
  }

  transact(body: TransactRequest) {
    return this.request<TransactResponse>('POST', '/api/transact', body);
  }

  getTransact(userId: string) {
    return this.request<GetTransactResponse>('GET', `/api/get-transact?user_id=${encodeURIComponent(userId)}`);
  }

  simdTransactBatch(body: SimdBatchRequest) {
    return this.request<SimdBatchResponse>('POST', '/api/simd/transact-batch', body);
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    const started = performance.now();
    const init: RequestInit = { method, headers: { Accept: 'application/json' } };
    if (body !== undefined) {
      init.headers = { ...init.headers, 'Content-Type': 'application/json; charset=utf-8' };
      init.body = JSON.stringify(body);
    }

    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}${path}`, init);
    } catch {
      const error = new ApiError(0, 'NETWORK_ERROR', `Server tidak dapat dihubungi di ${this.baseUrl}.`);
      this.record(method, path, 0, started, body, { error: { code: error.code, message: error.message } });
      throw error;
    }

    const json = (await res.json().catch(() => null)) as { error?: { code?: string; message?: string } } | null;
    this.record(method, path, res.status, started, body, json);
    if (!res.ok) {
      throw new ApiError(
        res.status,
        json?.error?.code ?? 'HTTP_ERROR',
        json?.error?.message ?? (res.statusText || `HTTP ${res.status}`),
      );
    }
    return json as T;
  }

  private record(method: 'GET' | 'POST', path: string, status: number, started: number, request: unknown, response: unknown) {
    this.last = {
      method,
      path,
      status,
      durationMs: performance.now() - started,
      at: new Date().toISOString(),
      request: request === undefined ? undefined : redactCiphertexts(request),
      response: redactCiphertexts(response),
    };
    for (const listener of this.listeners) listener(this.last);
  }
}
