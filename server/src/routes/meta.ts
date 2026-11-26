import { CATALOG } from '../catalog.js';
import type { Router } from '../http.js';

export function registerMeta(route: Router) {
  route('GET', '/api/health', () => ({ status: 200, body: { status: 'ok' } }));
  route('GET', '/api/catalog', () => ({ status: 200, body: CATALOG }));
}
