import { KEY_FILE_NAMES, USER_ID_PATTERN } from '../../crypto/keyfiles.js';
import type { AccountSummary } from '../../storage/accountStore.js';
import type { ZipEntry } from '../../storage/zip.js';
import type { AppContext, Page } from '../app.js';
import { accountBanner, callout, confirmDialog, errorCallout, notify, setBusy } from '../components.js';
import { element, errorMessage, escapeHtml, formatDateTime, nextPaint, ref } from '../dom.js';

export const accountsPage: Page = {
  route: '/akun',
  title: 'Akun & Kunci',
  icon: 'user',
  description:
    'Kelola pasangan kunci CKKS di perangkat ini: pilih akun aktif, ekspor cadangan, impor kunci dari perangkat lain, atau hapus kunci lokal.',
  render(ctx) {
    const { manager, config } = ctx;

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <div data-ref="persistence"></div>
        <wa-card>
          <div slot="header" class="comparison-title">Akun aktif</div>
          <div data-ref="current"></div>
        </wa-card>
        <wa-card>
          <div slot="header" class="comparison-title">Akun tersimpan di perangkat ini</div>
          <div data-ref="list"></div>
        </wa-card>
        <div class="two-col">
          <wa-card>
            <div slot="header" class="comparison-title">Impor berkas kunci</div>
            <form data-ref="import" class="wa-stack wa-gap-m">
              <label class="file-drop">
                <input type="file" name="files" multiple accept=".zip,.bin,.key,.json" data-ref="files" />
                <span data-ref="file-label">Pilih satu berkas .zip hasil ekspor, atau kelima berkas kunci.</span>
              </label>
              <p class="muted small">Berkas yang diperlukan: ${Object.values(KEY_FILE_NAMES).map((n) => `<code>${n}</code>`).join(', ')}. Pasangan kunci diverifikasi sebelum disimpan.</p>
              <div><wa-button type="submit" variant="brand" data-ref="import-submit">
                <wa-icon slot="start" library="system" name="file-zipper"></wa-icon>
                Impor &amp; verifikasi
              </wa-button></div>
            </form>
          </wa-card>
          <wa-card>
            <div slot="header" class="comparison-title">Buat kunci tanpa aktivasi</div>
            <form data-ref="create" class="wa-stack wa-gap-m" novalidate>
              <wa-input name="user_id" label="user_id" maxlength="64" autocomplete="off" required></wa-input>
              <wa-select name="profile_id" label="Profil" value="${escapeHtml(config.default_profile)}">
                ${Object.keys(config.profiles).map((id) => `<wa-option value="${escapeHtml(id)}">${escapeHtml(id)}</wa-option>`).join('')}
              </wa-select>
              <p class="muted small">Hanya membangkitkan dan menyimpan kunci lokal. Berguna untuk menguji akun yang belum aktif di server (U10). Untuk akun baru biasa, gunakan halaman <a href="#/activate">Activate</a>.</p>
              <div><wa-button type="submit" appearance="outlined" data-ref="create-submit">
                <wa-icon slot="start" library="system" name="plus"></wa-icon>
                Buat kunci lokal
              </wa-button></div>
            </form>
          </wa-card>
        </div>
        <div data-ref="status"></div>
      </div>
    `);

    if (!manager.persistent) {
      ref(node, 'persistence').append(
        callout(
          'warning',
          'Penyimpanan peramban (IndexedDB) tidak tersedia. Akun hanya tersimpan sampai halaman ditutup, jadi segera ekspor kuncinya.',
        ),
      );
    }

    const status = ref(node, 'status');
    const showError = (error: unknown, title: string) => status.replaceChildren(errorCallout(error, title));

    const render = async () => {
      const current = manager.current?.meta;
      ref(node, 'current').replaceChildren(
        current
          ? accountBanner(current.user_id, current.profile_id, current.scale_bits)
          : element('<p class="muted">Belum ada akun aktif. Pilih salah satu akun di bawah.</p>'),
      );
      const accounts = await manager.list();
      const list = ref(node, 'list');
      if (accounts.length === 0) {
        list.innerHTML = '<p class="muted">Belum ada akun di perangkat ini. Mulai dari halaman <a href="#/activate">Activate</a>.</p>';
        return;
      }
      const table = element(`
        <div class="table-scroll">
          <table class="data-table">
            <thead><tr><th>user_id</th><th>Profil</th><th>Δ</th><th>Dibuat</th><th class="actions">Aksi</th></tr></thead>
            <tbody></tbody>
          </table>
        </div>
      `);
      table.querySelector('tbody')!.append(...accounts.map((a) => row(ctx, a, a.user_id === current?.user_id)));
      list.replaceChildren(table);
    };

    const row = (app: AppContext, account: AccountSummary, isCurrent: boolean) => {
      const tr = element<HTMLTableRowElement>(`
        <table><tbody><tr class="${isCurrent ? 'is-current' : ''}">
          <td><strong>${escapeHtml(account.user_id)}</strong> ${isCurrent ? '<wa-tag size="s" variant="brand">aktif</wa-tag>' : ''}</td>
          <td>${escapeHtml(account.profile_id)}</td>
          <td>2^${account.scale_bits}</td>
          <td>${escapeHtml(formatDateTime(account.created_at))}</td>
          <td class="actions"><div class="wa-cluster wa-gap-2xs" data-ref="actions"></div></td>
        </tr></tbody></table>
      `).querySelector('tr')!;
      const actions = ref(tr, 'actions');
      const action = (label: string, icon: string, options: string, task: (button: HTMLElement) => Promise<void>) => {
        const button = element(`<wa-button size="s" ${options}><wa-icon slot="start" library="system" name="${icon}"></wa-icon>${escapeHtml(label)}</wa-button>`);
        button.addEventListener('click', async () => {
          setBusy(button, true);
          await nextPaint();
          try {
            await task(button);
          } catch (error) {
            showError(error, `${label} gagal`);
          } finally {
            setBusy(button, false);
          }
        });
        actions.append(button);
      };

      if (!isCurrent) {
        action('Pilih', 'check', 'variant="brand" appearance="filled"', async () => {
          await manager.select(account.user_id);
          app.accountChanged();
          status.replaceChildren();
          notify(`Akun ${account.user_id} aktif.`);
          await render();
        });
      }
      action('Ekspor .zip', 'file-zipper', 'appearance="outlined"', async () => {
        download(`${account.user_id}-keys.zip`, await manager.exportZip(account.user_id), 'application/zip');
        notify(`Kunci ${account.user_id} diekspor. Simpan berkas ini dengan aman karena berisi secret key.`, 'warning');
      });
      action('Ekspor berkas', 'file', 'appearance="outlined"', async () => {
        for (const file of await manager.exportFiles(account.user_id)) download(file.name, file.data);
        notify(`Lima berkas kunci ${account.user_id} diekspor.`, 'warning');
      });
      action('Hapus', 'xmark', 'variant="danger" appearance="outlined"', async () => {
        const ok = await confirmDialog(
          'Hapus kunci lokal',
          `Hapus kunci ${account.user_id} dari perangkat ini? Tanpa berkas ekspor, saldo dan riwayat akun ini tidak bisa didekripsi lagi.`,
          'Hapus',
        );
        if (!ok) return;
        await manager.remove(account.user_id);
        app.accountChanged();
        notify(`Akun ${account.user_id} dihapus dari perangkat ini.`, 'neutral');
        await render();
      });
      return tr;
    };

    const importForm = ref<HTMLFormElement>(node, 'import');
    const fileInput = ref<HTMLInputElement>(node, 'files');
    fileInput.addEventListener('change', () => {
      const names = [...(fileInput.files ?? [])].map((f) => f.name);
      ref(node, 'file-label').textContent = names.length ? names.join(', ') : 'Pilih satu berkas .zip hasil ekspor, atau kelima berkas kunci.';
    });
    importForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const files = [...(fileInput.files ?? [])];
      if (files.length === 0) {
        showError(new RangeError('Pilih berkas kunci terlebih dahulu.'), 'Impor gagal');
        return;
      }
      const button = ref(node, 'import-submit');
      setBusy(button, true);
      await nextPaint();
      try {
        const entries: ZipEntry[] = await Promise.all(
          files.map(async (f) => ({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) })),
        );
        const meta = await manager.import(entries);
        await manager.select(meta.user_id);
        ctx.accountChanged();
        importForm.reset();
        ref(node, 'file-label').textContent = 'Pilih satu berkas .zip hasil ekspor, atau kelima berkas kunci.';
        status.replaceChildren(
          callout('success', `Kunci <strong>${escapeHtml(meta.user_id)}</strong> berhasil diimpor, diverifikasi, dan dipilih sebagai akun aktif.`, 'check'),
        );
        await render();
      } catch (error) {
        showError(error, 'Impor gagal');
      } finally {
        setBusy(button, false);
      }
    });

    const createForm = ref<HTMLFormElement>(node, 'create');
    const userInput = createForm.querySelector('wa-input')!;
    const profileSelect = createForm.querySelector('wa-select')!;
    createForm.addEventListener('submit', async (event) => {
      event.preventDefault();
      const userId = String(userInput.value ?? '').trim();
      if (!USER_ID_PATTERN.test(userId)) {
        userInput.setCustomValidity('user_id harus 1 sampai 64 karakter: huruf, angka, _ atau -.');
        userInput.reportValidity();
        return;
      }
      userInput.setCustomValidity('');
      const button = ref(node, 'create-submit');
      setBusy(button, true);
      await nextPaint();
      try {
        await manager.create(userId, String(profileSelect.value));
        await manager.select(userId);
        ctx.accountChanged();
        createForm.reset();
        status.replaceChildren(
          callout('success', `Kunci lokal <strong>${escapeHtml(userId)}</strong> dibuat dan dipilih. Akun ini belum aktif di server.`, 'check'),
        );
        await render();
      } catch (error) {
        showError(error, 'Gagal membuat kunci');
      } finally {
        setBusy(button, false);
      }
    });

    void render().catch((error) => showError(new Error(errorMessage(error)), 'Gagal memuat daftar akun'));
    return node;
  },
};

function download(name: string, data: Uint8Array, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data as BlobPart], { type }));
  const link = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
