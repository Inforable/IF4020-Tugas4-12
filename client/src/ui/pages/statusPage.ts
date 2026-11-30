import { loadSeal } from '../../crypto/seal.js';
import type { Page } from '../app.js';
import { tag } from '../components.js';
import { element, errorMessage, escapeHtml, ref } from '../dom.js';

export const statusPage: Page = {
  route: '/status',
  title: 'Status Sistem',
  icon: 'gear',
  description: 'Pemeriksaan kesiapan klien: konfigurasi API, profil CKKS, pustaka node-seal (WASM), dan koneksi ke server.',
  render(ctx) {
    const { api, config, manager } = ctx;
    const node = element(`
      <wa-card>
        <ul class="checks" data-ref="checks"></ul>
      </wa-card>
    `);
    const list = ref(node, 'checks');

    const check = async (label: string, task: () => Promise<string> | string) => {
      const item = element(`
        <li>
          <div class="check-head"><strong>${escapeHtml(label)}</strong><span data-ref="state"></span></div>
          <code data-ref="detail"></code>
        </li>
      `);
      const state = ref(item, 'state');
      const detail = ref(item, 'detail');
      state.replaceChildren(tag('memeriksa…', 'neutral'));
      list.append(item);
      try {
        detail.textContent = await task();
        state.replaceChildren(tag('OK', 'success'));
      } catch (error) {
        detail.textContent = errorMessage(error);
        state.replaceChildren(tag('Gagal', 'danger'));
      }
    };

    void check('Konfigurasi API', () => `VITE_API_BASE_URL = ${api.baseUrl}`);
    void check('Profil CKKS (config/ckks-profiles.json)', () => {
      const { name, version, upstream_seal_version } = config.library;
      return `${name}@${version} (SEAL ${upstream_seal_version}); profil: ${Object.keys(config.profiles).join(', ')}; default: ${config.default_profile}`;
    });
    void check('Memuat node-seal (WASM)', async () => {
      const start = performance.now();
      const seal = await loadSeal();
      if (seal.SchemeType.ckks === undefined) throw new Error('SchemeType.ckks tidak tersedia');
      return `SEAL siap dalam ${(performance.now() - start).toFixed(0)} ms`;
    });
    void check('Penyimpanan kunci lokal', async () => {
      const accounts = await manager.list();
      return `${manager.persistent ? 'IndexedDB (persisten)' : 'memori (hilang saat halaman ditutup)'}; ${accounts.length} akun tersimpan`;
    });
    void check('Server /api/health', async () => `status: ${(await api.health()).status}`);
    void check('Katalog /api/catalog', async () => {
      const catalog = await api.catalog();
      return `${catalog.products.length} produk, ${catalog.discounts.length} kode diskon (${catalog.currency})`;
    });

    return node;
  },
};
