import { AccountManager } from './accounts';
import { fetchCatalog, fetchHealth } from './api';
import { CKKS_CONFIG, PROFILE_IDS } from './config';
import { loadSeal } from './crypto/seal';
import { API_BASE_URL } from './env';
import { openAccountStore } from './storage/accountStore';
import { mountAccountPanel } from './ui/accountPanel';

const list = document.querySelector<HTMLUListElement>('#checks')!;

async function check(label: string, task: () => Promise<string> | string) {
  const li = document.createElement('li');
  li.className = 'status-pending';
  li.innerHTML = '<span class="label"></span><span class="detail"></span>';
  li.querySelector('.label')!.textContent = label;
  const detail = li.querySelector<HTMLSpanElement>('.detail')!;
  list.append(li);
  try {
    detail.textContent = await task();
    li.className = 'status-ok';
  } catch (e) {
    detail.textContent = e instanceof Error ? e.message : String(e);
    li.className = 'status-fail';
    console.error(`[${label}]`, e);
  }
}

void check('Konfigurasi API', () => `VITE_API_BASE_URL = ${API_BASE_URL}`);

void check('Profil CKKS (config/ckks-profiles.json)', () => {
  const { name, version, upstream_seal_version } = CKKS_CONFIG.library;
  return `${name}@${version} (SEAL ${upstream_seal_version}); profil: ${PROFILE_IDS.join(', ')}; default: ${CKKS_CONFIG.default_profile}`;
});

void check('Memuat node-seal (WASM)', async () => {
  const start = performance.now();
  const seal = await loadSeal();
  const ms = (performance.now() - start).toFixed(0);
  if (seal.SchemeType.ckks === undefined) throw new Error('SchemeType.ckks tidak tersedia');
  return `SEAL siap dalam ${ms} ms`;
});

void check('Server /api/health', async () => {
  const { status } = await fetchHealth();
  return `status: ${status}`;
});

void check('Katalog /api/catalog', async () => {
  const catalog = await fetchCatalog();
  return `${catalog.products.length} produk, ${catalog.discounts.length} kode diskon (${catalog.currency})`;
});

const manager = new AccountManager(await openAccountStore(), CKKS_CONFIG.profiles);
await manager.restoreSelection();
mountAccountPanel(document.querySelector<HTMLElement>('#accounts')!, {
  manager,
  profileIds: PROFILE_IDS,
  defaultProfileId: CKKS_CONFIG.default_profile,
});
