import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Router } from '../http.js';

const catalogPath = fileURLToPath(new URL('../../../data/catalog.json', import.meta.url));

export function registerMeta(route: Router) {
  route('GET', '/api/health', () => ({ status: 200, body: { status: 'ok' } }));
  route('GET', '/api/catalog', () => ({ status: 200, body: JSON.parse(readFileSync(catalogPath, 'utf8')) }));
}
