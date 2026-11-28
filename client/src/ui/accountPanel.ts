import type { AccountManager } from '../accounts.js';
import type { AccountSummary } from '../storage/accountStore.js';
import type { ZipEntry } from '../storage/zip.js';

export interface AccountPanelOptions {
  manager: AccountManager;
  profileIds: readonly string[];
  defaultProfileId: string;
  onSelectionChange?: () => void;
}

export function mountAccountPanel(root: HTMLElement, options: AccountPanelOptions): () => Promise<void> {
  const { manager, profileIds, defaultProfileId, onSelectionChange } = options;

  root.innerHTML = `
    <h2>Akun &amp; Kunci</h2>
    <p class="notice" data-ref="persistence" hidden>
      Penyimpanan peramban tidak tersedia. Akun hanya tersimpan sampai halaman ditutup, jadi ekspor kuncinya.
    </p>
    <p data-ref="current" class="current"></p>
    <form data-ref="create" class="row">
      <input name="user_id" placeholder="user_id" required pattern="[A-Za-z0-9_\\-]{1,64}" maxlength="64" />
      <select name="profile_id"></select>
      <button type="submit">Buat kunci baru</button>
    </form>
    <form data-ref="import" class="row">
      <input name="files" type="file" multiple accept=".zip,.bin,.key,.json" required />
      <button type="submit">Impor kunci</button>
    </form>
    <p class="muted small">Impor menerima satu berkas .zip hasil ekspor, atau kelima berkas: params.bin, secret.key, public.key, relin.key, account.meta.json.</p>
    <p data-ref="status" class="status" role="status"></p>
    <table class="accounts">
      <thead><tr><th>user_id</th><th>Profil</th><th>Dibuat</th><th></th></tr></thead>
      <tbody data-ref="list"></tbody>
    </table>
  `;

  const ref = <T extends HTMLElement>(name: string) => root.querySelector<T>(`[data-ref="${name}"]`)!;
  const statusEl = ref<HTMLParagraphElement>('status');
  const listEl = ref<HTMLTableSectionElement>('list');
  const currentEl = ref<HTMLParagraphElement>('current');
  const createForm = ref<HTMLFormElement>('create');
  const importForm = ref<HTMLFormElement>('import');
  const profileSelect = createForm.querySelector<HTMLSelectElement>('select')!;

  ref('persistence').hidden = manager.persistent;
  for (const id of profileIds) profileSelect.add(new Option(id, id, false, id === defaultProfileId));

  const setStatus = (message: string, kind: 'ok' | 'fail' | 'pending' = 'ok') => {
    statusEl.textContent = message;
    statusEl.className = `status status-${kind}`;
  };

  const busy = async (label: string, task: () => Promise<string>) => {
    setStatus(`${label}…`, 'pending');
    root.querySelectorAll('button').forEach((b) => (b.disabled = true));
    try {
      setStatus(await task(), 'ok');
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e), 'fail');
    } finally {
      root.querySelectorAll('button').forEach((b) => (b.disabled = false));
      await render();
    }
  };

  const render = async () => {
    const accounts = await manager.list();
    const current = manager.current?.meta;
    currentEl.textContent = current
      ? `Akun aktif: ${current.user_id} (profil ${current.profile_id}, Δ = 2^${current.scale_bits})`
      : 'Belum ada akun aktif.';
    listEl.replaceChildren(...accounts.map((a) => renderRow(a, a.user_id === current?.user_id)));
    if (accounts.length === 0) {
      const row = listEl.insertRow();
      const cell = row.insertCell();
      cell.colSpan = 4;
      cell.className = 'muted';
      cell.textContent = 'Belum ada akun di perangkat ini.';
    }
  };

  const renderRow = (account: AccountSummary, isCurrent: boolean) => {
    const row = document.createElement('tr');
    if (isCurrent) row.className = 'is-current';
    for (const text of [account.user_id, account.profile_id, new Date(account.created_at).toLocaleString('id-ID')]) {
      row.insertCell().textContent = text;
    }
    const actions = row.insertCell();
    actions.className = 'actions';
    const button = (label: string, onClick: () => void) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = label;
      b.addEventListener('click', onClick);
      actions.append(b);
    };
    if (!isCurrent) {
      button('Pilih', () =>
        busy(`Memuat kunci ${account.user_id}`, async () => {
          await manager.select(account.user_id);
          onSelectionChange?.();
          return `Akun ${account.user_id} aktif.`;
        }),
      );
    }
    button('Ekspor .zip', () =>
      busy(`Mengekspor ${account.user_id}`, async () => {
        download(`${account.user_id}-keys.zip`, await manager.exportZip(account.user_id), 'application/zip');
        return `Kunci ${account.user_id} diekspor. Simpan berkas ini dengan aman karena berisi secret key.`;
      }),
    );
    button('Ekspor berkas', () =>
      busy(`Mengekspor ${account.user_id}`, async () => {
        for (const file of await manager.exportFiles(account.user_id)) download(file.name, file.data);
        return `Lima berkas kunci ${account.user_id} diekspor.`;
      }),
    );
    button('Hapus', () => {
      if (!confirm(`Hapus kunci ${account.user_id} dari perangkat ini? Tanpa ekspor, saldo akun ini tidak bisa didekripsi lagi.`)) return;
      void busy(`Menghapus ${account.user_id}`, async () => {
        await manager.remove(account.user_id);
        onSelectionChange?.();
        return `Akun ${account.user_id} dihapus dari perangkat ini.`;
      });
    });
    return row;
  };

  createForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const data = new FormData(createForm);
    const userId = String(data.get('user_id')).trim();
    const profileId = String(data.get('profile_id'));
    void busy(`Membangkitkan kunci ${profileId}`, async () => {
      await manager.create(userId, profileId);
      await manager.select(userId);
      onSelectionChange?.();
      createForm.reset();
      profileSelect.value = defaultProfileId;
      return `Kunci untuk ${userId} dibuat dan disimpan di perangkat ini.`;
    });
  });

  importForm.addEventListener('submit', (event) => {
    event.preventDefault();
    const input = importForm.querySelector<HTMLInputElement>('input[type="file"]')!;
    const files = [...(input.files ?? [])];
    void busy('Memverifikasi berkas kunci', async () => {
      const entries: ZipEntry[] = await Promise.all(
        files.map(async (f) => ({ name: f.name, data: new Uint8Array(await f.arrayBuffer()) })),
      );
      const meta = await manager.import(entries);
      await manager.select(meta.user_id);
      onSelectionChange?.();
      importForm.reset();
      return `Kunci ${meta.user_id} berhasil diimpor dan diverifikasi.`;
    });
  });

  void render();
  return render;
}

function download(name: string, data: Uint8Array, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data as BlobPart], { type }));
  const link = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
