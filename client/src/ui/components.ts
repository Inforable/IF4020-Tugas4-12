import { ApiError, CIPHERTEXT_PREVIEW_CHARS, type ApiClient, type ApiExchange } from '../api.js';
import type { BillCheck, MoneyReading } from '../shop.js';
import type { BalanceReading, StepTiming } from '../wallet.js';
import { element, errorMessage, escapeHtml, formatMs, formatRaw, formatRupiah, formatRupiahCents, ref } from './dom.js';

type Variant = 'brand' | 'success' | 'warning' | 'danger' | 'neutral';

export interface CiphertextItem {
  label: string;
  value: string;
  direction: 'sent' | 'received';
}

const approxBytes = (b64: string) => Math.floor((b64.length * 3) / 4) - (b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0);

const formatBytes = (bytes: number) =>
  bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(2)} MiB` : `${(bytes / 1024).toFixed(1)} KiB`;

export function ciphertextPreview(item: CiphertextItem): HTMLElement {
  const node = element(`
    <div class="ciphertext">
      <div class="ciphertext-head">
        <wa-tag size="s" variant="${item.direction === 'sent' ? 'brand' : 'neutral'}" appearance="outlined">
          ${item.direction === 'sent' ? 'dikirim ke server' : 'diterima dari server'}
        </wa-tag>
        <span class="ciphertext-label">${escapeHtml(item.label)}</span>
        <wa-copy-button data-ref="copy" copy-label="Salin Base64 lengkap" success-label="Tersalin"></wa-copy-button>
      </div>
      <code class="ciphertext-body">${escapeHtml(item.value.slice(0, CIPHERTEXT_PREVIEW_CHARS))}${item.value.length > CIPHERTEXT_PREVIEW_CHARS ? '…' : ''}</code>
      <div class="ciphertext-meta">${item.value.length.toLocaleString('id-ID')} karakter Base64 · ${formatBytes(approxBytes(item.value))}</div>
    </div>
  `);
  ref<HTMLElement & { value: string }>(node, 'copy').value = item.value;
  return node;
}

export function cipherComparison(title: string, ciphertexts: CiphertextItem[], plaintext: Node): HTMLElement {
  const node = element(`
    <wa-card class="comparison">
      <div slot="header" class="comparison-title">${escapeHtml(title)}</div>
      <div class="comparison-grid">
        <section>
          <h3 class="section-label">Ciphertext (yang dilihat server)</h3>
          <div class="wa-stack wa-gap-s" data-ref="ciphertexts"></div>
        </section>
        <section>
          <h3 class="section-label">Hasil dekripsi di klien</h3>
          <div data-ref="plaintext"></div>
        </section>
      </div>
    </wa-card>
  `);
  ref(node, 'ciphertexts').append(...ciphertexts.map(ciphertextPreview));
  ref(node, 'plaintext').append(plaintext);
  return node;
}

export function balanceFigure(reading: BalanceReading, caption = 'Saldo'): HTMLElement {
  const node = element(`
    <div class="figure">
      <div class="figure-caption">${escapeHtml(caption)}</div>
      <div class="figure-value ${reading.negative ? 'is-negative' : ''}">${formatRupiahCents(reading.cents)}</div>
      <div class="figure-raw">
        nilai mentah slot[0]: <code>${formatRaw(reading.raw)}</code><br />
        dibulatkan ke rupiah: <strong>${formatRupiah(reading.rounded)}</strong>
      </div>
      <div class="wa-cluster wa-gap-xs" data-ref="tags"></div>
    </div>
  `);
  const tags = ref(node, 'tags');
  if (reading.negative) tags.append(tag('Saldo negatif', 'danger'));
  else if (reading.nearZero) tags.append(tag('≈ 0 (dalam toleransi)', 'success'));
  else tags.append(tag('Saldo positif', 'success'));
  return node;
}

export function billFigure(bill: MoneyReading, check: BillCheck | undefined, caption = 'Tagihan'): HTMLElement {
  const node = element(`
    <div class="figure">
      <div class="figure-caption">${escapeHtml(caption)}</div>
      <div class="figure-value">${formatRupiahCents(bill.cents)}</div>
      <div class="figure-raw">
        nilai mentah slot[0]: <code>${formatRaw(bill.raw)}</code>
        ${check ? `<br />acuan p × q × (1 − d) − k: <strong>${formatRupiahCents(check.expected)}</strong>` : ''}
      </div>
      <div class="wa-cluster wa-gap-xs" data-ref="tags"></div>
    </div>
  `);
  if (check) {
    ref(node, 'tags').append(
      check.withinTolerance
        ? tag(`sesuai acuan (selisih ${check.deviation.toExponential(2)})`, 'success')
        : tag(`menyimpang ${formatRaw(check.deviation)} dari acuan`, 'warning'),
    );
  }
  return node;
}

export function negativeBalanceCallout(raw: number, threshold: number, profileId: string): HTMLElement {
  return callout(
    'danger',
    `<strong>Saldo negatif.</strong> slot[0] = <code>${formatRaw(raw)}</code> berada di bawah ambang <code>${threshold}</code> profil ${escapeHtml(profileId)}. Server tidak dapat menolak transaksi karena tidak pernah melihat nilai saldo (skenario U06).`,
    'circle-xmark',
  );
}

export function figure(caption: string, value: string, detail?: string): HTMLElement {
  return element(`
    <div class="figure">
      <div class="figure-caption">${escapeHtml(caption)}</div>
      <div class="figure-value">${escapeHtml(value)}</div>
      ${detail ? `<div class="figure-raw">${escapeHtml(detail)}</div>` : ''}
    </div>
  `);
}

export function tag(text: string, variant: Variant = 'neutral'): HTMLElement {
  const node = element(`<wa-tag size="s" variant="${variant}"></wa-tag>`);
  node.textContent = text;
  return node;
}

export function stepsList(steps: StepTiming[], extra?: { label: string; ms: number }): HTMLElement {
  const all = extra ? [...steps, extra] : steps;
  const total = steps.reduce((sum, s) => sum + s.ms, 0);
  return element(`
    <wa-details summary="Rincian waktu (${formatMs(total)})" class="steps">
      <ol class="steps-list">
        ${all.map((s) => `<li><span>${escapeHtml(s.label)}</span><code>${formatMs(s.ms)}</code></li>`).join('')}
      </ol>
    </wa-details>
  `);
}

const ERROR_HINTS: Record<string, string> = {
  NETWORK_ERROR: 'Pastikan server berjalan (npm run server) dan VITE_API_BASE_URL menunjuk ke alamat yang benar.',
  ACCOUNT_NOT_FOUND:
    'Akun ini belum diaktifkan di server. Aktifkan lewat halaman Activate; kunci lokal yang sudah ada akan dipakai ulang.',
  ACCOUNT_ALREADY_ACTIVE:
    'Server sudah memiliki akun dengan user_id ini. Impor berkas kunci akun tersebut di halaman Akun & Kunci, atau gunakan user_id lain.',
  CONTEXT_MISMATCH: 'Ciphertext tidak cocok dengan parameter akun di server. Pastikan kunci yang dipilih adalah kunci akun ini.',
  INVALID_SEAL_OBJECT: 'Server tidak dapat membaca objek SEAL yang dikirim.',
  BATCH_CAPACITY_EXCEEDED: 'Jumlah item batch harus antara 1 dan N/2 slot sesuai parameter akun.',
};

export function errorCallout(error: unknown, title = 'Permintaan gagal'): HTMLElement {
  const code = error instanceof ApiError ? error.code : error instanceof RangeError ? 'INPUT_TIDAK_VALID' : undefined;
  const node = element(`
    <wa-callout variant="danger" class="error">
      <wa-icon slot="icon" library="system" name="circle-xmark"></wa-icon>
      <strong>${escapeHtml(title)}</strong>
      ${code ? `<code class="error-code">${escapeHtml(code)}</code>` : ''}
      ${error instanceof ApiError && error.status ? `<span class="error-status">HTTP ${error.status}</span>` : ''}
      <div data-ref="message"></div>
      ${code && ERROR_HINTS[code] ? `<div class="error-hint">${escapeHtml(ERROR_HINTS[code])}</div>` : ''}
    </wa-callout>
  `);
  ref(node, 'message').textContent = errorMessage(error);
  return node;
}

export function callout(variant: Variant, markup: string, icon = 'circle-question'): HTMLElement {
  return element(`
    <wa-callout variant="${variant}">
      <wa-icon slot="icon" library="system" name="${icon}"></wa-icon>
      ${markup}
    </wa-callout>
  `);
}

export function requireAccountCallout(): HTMLElement {
  return callout(
    'warning',
    'Belum ada akun aktif. Aktifkan akun baru di <a href="#/activate">Activate</a> atau pilih/impor akun di <a href="#/akun">Akun &amp; Kunci</a>.',
    'user',
  );
}

export function accountBanner(userId: string, profileId: string, scaleBits: number): HTMLElement {
  return element(`
    <div class="account-banner wa-cluster wa-gap-s">
      <wa-icon library="system" name="user"></wa-icon>
      <strong>${escapeHtml(userId)}</strong>
      <wa-tag size="s" appearance="outlined">${escapeHtml(profileId)}</wa-tag>
      <wa-tag size="s" appearance="outlined">Δ = 2^${scaleBits}</wa-tag>
    </div>
  `);
}

export function apiLogPanel(api: ApiClient, onCleanup: (dispose: () => void) => void): HTMLElement {
  const node = element(`
    <wa-details class="api-log" summary="JSON request/response terakhir (ciphertext dipotong)">
      <div class="api-log-head">
        <code data-ref="line"></code>
        <wa-copy-button data-ref="copy" copy-label="Salin JSON" success-label="Tersalin"></wa-copy-button>
      </div>
      <div class="api-log-grid">
        <section><h3 class="section-label">Request</h3><pre data-ref="request"></pre></section>
        <section><h3 class="section-label">Response</h3><pre data-ref="response"></pre></section>
      </div>
    </wa-details>
  `);
  const show = (exchange: ApiExchange | undefined) => {
    ref(node, 'line').textContent = exchange
      ? `${exchange.method} ${exchange.path} → ${exchange.status || 'gagal terhubung'} · ${formatMs(exchange.durationMs)}`
      : 'Belum ada permintaan ke server.';
    ref(node, 'request').textContent = exchange?.request === undefined ? '(tanpa body)' : JSON.stringify(exchange.request, null, 2);
    ref(node, 'response').textContent = exchange ? JSON.stringify(exchange.response, null, 2) : '';
    ref<HTMLElement & { value: string }>(node, 'copy').value = exchange ? JSON.stringify(exchange, null, 2) : '';
  };
  show(api.lastExchange);
  onCleanup(api.onExchange(show));
  return node;
}

export function notify(message: string, variant: Variant = 'success'): void {
  const toast = document.querySelector('wa-toast');
  void toast?.create(message, { variant, duration: 4000 });
}

export function confirmDialog(label: string, message: string, confirmText: string): Promise<boolean> {
  return new Promise((resolve) => {
    const dialog = element<HTMLElement & { open: boolean }>(`
      <wa-dialog label="${escapeHtml(label)}">
        <p data-ref="message"></p>
        <wa-button slot="footer" appearance="plain" data-ref="cancel">Batal</wa-button>
        <wa-button slot="footer" variant="danger" data-ref="confirm">${escapeHtml(confirmText)}</wa-button>
      </wa-dialog>
    `);
    ref(dialog, 'message').textContent = message;
    let confirmed = false;
    ref(dialog, 'confirm').addEventListener('click', () => {
      confirmed = true;
      dialog.open = false;
    });
    ref(dialog, 'cancel').addEventListener('click', () => (dialog.open = false));
    dialog.addEventListener('wa-after-hide', (event) => {
      if (event.target !== dialog) return;
      dialog.remove();
      resolve(confirmed);
    });
    document.body.append(dialog);
    requestAnimationFrame(() => (dialog.open = true));
  });
}

export function setBusy(button: HTMLElement, busy: boolean): void {
  button.toggleAttribute('loading', busy);
  button.toggleAttribute('disabled', busy);
}
