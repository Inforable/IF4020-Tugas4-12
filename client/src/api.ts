import { API_BASE_URL } from './env';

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

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

async function getJson<T>(path: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}${path}`, { headers: { Accept: 'application/json' } });
  } catch {
    throw new ApiError(0, 'NETWORK_ERROR', `Server tidak dapat dihubungi di ${API_BASE_URL}`);
  }
  const body = (await res.json().catch(() => null)) as { error?: { code: string; message: string } } | null;
  if (!res.ok) {
    throw new ApiError(res.status, body?.error?.code ?? 'HTTP_ERROR', body?.error?.message ?? res.statusText);
  }
  return body as T;
}

export const fetchHealth = () => getJson<{ status: string }>('/api/health');
export const fetchCatalog = () => getJson<Catalog>('/api/catalog');
