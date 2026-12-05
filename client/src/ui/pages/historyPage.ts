import type { Catalog } from '../../api.js';
import { getTransactions, loadCatalog, type TransactionRow } from '../../shop.js';
import type { Page } from '../app.js';
import {
  accountBanner,
  apiLogPanel,
  billFigure,
  callout,
  cipherComparison,
  errorCallout,
  figure,
  requireAccountCallout,
  setBusy,
  stepsList,
  tag,
} from '../components.js';
import { element, escapeHtml, formatDateTime, formatRaw, formatRupiahCents, nextPaint, ref } from '../dom.js';

const money = (value: number) => (Number.isFinite(value) ? formatRupiahCents(value) : '-');
const shortId = (id: string) => (id.length > 14 ? `${id.slice(0, 11)}…` : id);
const raw = (value: number) => (Number.isFinite(value) ? formatRaw(value) : '-');

export const historyPage: Page = {
  route: '/riwayat',
  title: 'GetTransact',
  icon: 'clock',
  description:
    'Mengambil riwayat transaksi terenkripsi dari server, lalu mendekripsi metadata [produk, kuantitas, diskon] dan tagihan setiap transaksi di peramban.',
  async render(ctx) {
    const session = ctx.manager.current;
    if (!session) return requireAccountCallout();
    const { meta } = session;
    const idTolerance = session.ctx.profile.tolerances.id_round_tolerance;

    let catalog: Catalog;
    try {
      catalog = await loadCatalog(ctx.api);
    } catch (error) {
      return errorCallout(error, 'Katalog tidak dapat dimuat');
    }

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <wa-card>
          <div class="toolbar">
            <div data-ref="banner"></div>
            <wa-button variant="brand" data-ref="refresh">
              <wa-icon slot="start" library="system" name="clock"></wa-icon>
              Muat riwayat
            </wa-button>
          </div>
        </wa-card>
        <div data-ref="result" class="wa-stack wa-gap-m"></div>
        <div data-ref="log"></div>
      </div>
    `);
    ref(node, 'banner').append(accountBanner(meta.user_id, meta.profile_id, meta.scale_bits));
    ref(node, 'log').append(apiLogPanel(ctx.api, ctx.onCleanup));
    const button = ref(node, 'refresh');
    const result = ref(node, 'result');

    const detail = (row: TransactionRow, index: number) => {
      const plaintext = element('<div class="wa-stack wa-gap-m"></div>');
      const [p, q, d] = row.metadataRaw;
      const vector = figure(
        'Metadata hasil dekripsi',
        row.metadata.valid
          ? `${row.metadata.productId} · ${row.quantity.value} · ${row.metadata.discountCode}`
          : 'Gagal dipulihkan',
        `slot mentah [${raw(p)}, ${raw(q)}, ${raw(d)}] · toleransi ID ±${idTolerance}`,
      );
      plaintext.append(vector);
      if (!row.metadata.valid) {
        plaintext.append(
          callout('danger', `<ul class="issues">${row.metadata.issues.map((i) => `<li>${escapeHtml(i)}</li>`).join('')}</ul>`, 'circle-xmark'),
        );
      }
      plaintext.append(billFigure(row.bill, row.check, 'Tagihan hasil dekripsi'));
      return cipherComparison(
        `Detail transaksi #${index + 1} · ${row.record.tx_id}`,
        [
          { label: 'metadata_ciphertext_b64', value: row.record.metadata_ciphertext_b64, direction: 'received' },
          { label: 'bill_ciphertext_b64', value: row.record.bill_ciphertext_b64, direction: 'received' },
        ],
        plaintext,
      );
    };

    const run = async () => {
      setBusy(button, true);
      await nextPaint();
      try {
        const outcome = await getTransactions(session, ctx.api, catalog);
        const { rows } = outcome;
        if (rows.length === 0) {
          result.replaceChildren(
            callout('neutral', 'Belum ada transaksi untuk akun ini. Lakukan pembelian di halaman <a href="#/transact">Transact</a>.'),
            stepsList(outcome.steps),
          );
          return;
        }

        const summary = element(`
          <div class="stat-grid">
            <wa-card><div class="figure-caption">Jumlah transaksi</div><div class="figure-value">${rows.length}</div></wa-card>
            <wa-card><div class="figure-caption">Total tagihan (dekripsi)</div><div class="figure-value">${escapeHtml(money(outcome.totalBill))}</div></wa-card>
            <wa-card><div class="figure-caption">Metadata gagal dipulihkan</div><div class="figure-value ${outcome.invalidCount ? 'is-negative' : ''}">${outcome.invalidCount}</div></wa-card>
          </div>
        `);

        const table = element(`
          <wa-card>
            <div slot="header" class="comparison-title">Riwayat transaksi (terlama → terbaru)</div>
            <div class="table-scroll">
              <table class="data-table history-table">
                <thead>
                  <tr>
                    <th>#</th><th>tx_id</th><th>Waktu</th><th>Produk</th><th class="num">Kuantitas</th><th>Diskon</th>
                    <th class="num">Tagihan (mentah)</th><th class="num">Tagihan</th><th>Status</th>
                  </tr>
                </thead>
                <tbody></tbody>
              </table>
            </div>
            <p class="muted small">Klik baris untuk melihat ciphertext dan hasil dekripsinya.</p>
          </wa-card>
        `);
        const tbody = table.querySelector('tbody')!;
        const detailHost = element('<div></div>');
        let selected = rows.length - 1;

        const select = (index: number) => {
          selected = index;
          tbody.querySelectorAll('tr').forEach((tr, i) => tr.classList.toggle('is-current', i === index));
          detailHost.replaceChildren(detail(rows[index], index));
        };

        rows.forEach((row, index) => {
          const tr = element<HTMLTableRowElement>(`
            <table><tbody><tr class="clickable ${row.metadata.valid ? '' : 'is-invalid'}" tabindex="0">
              <td>${index + 1}</td>
              <td class="nowrap"><code title="${escapeHtml(row.record.tx_id)}">${escapeHtml(shortId(row.record.tx_id))}</code></td>
              <td class="nowrap">${escapeHtml(formatDateTime(row.record.created_at))}</td>
              <td>${row.product ? `${escapeHtml(row.product.product_id)}<div class="muted small">${escapeHtml(row.product.name)}</div>` : '-'}</td>
              <td class="num">${row.quantity.value ?? '-'}</td>
              <td class="nowrap">${row.discount ? escapeHtml(row.discount.discount_code === 'NONE' ? 'Tanpa diskon' : row.discount.discount_code) : '-'}</td>
              <td class="num nowrap"><code>${escapeHtml(raw(row.bill.raw))}</code></td>
              <td class="num nowrap">${escapeHtml(money(row.bill.cents))}</td>
              <td data-ref="status"></td>
            </tr></tbody></table>
          `).querySelector('tr')!;
          ref(tr, 'status').append(
            row.metadata.valid ? tag('OK', 'success') : tag('Metadata rusak / kunci salah', 'danger'),
          );
          tr.addEventListener('click', () => select(index));
          tr.addEventListener('keydown', (event) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault();
              select(index);
            }
          });
          tbody.append(tr);
        });

        const children: HTMLElement[] = [summary];
        if (outcome.invalidCount) {
          children.push(
            callout(
              'danger',
              `<strong>${outcome.invalidCount} transaksi tidak dapat dipulihkan.</strong> Nilai ID hasil dekripsi menyimpang lebih dari ±${idTolerance} dari bilangan bulat, biasanya karena ciphertext didekripsi dengan kunci yang salah atau rusak (skenario U03/U09).`,
              'circle-xmark',
            ),
          );
        }
        children.push(table, detailHost, stepsList(outcome.steps));
        result.replaceChildren(...children);
        select(selected);
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Gagal memuat riwayat'));
      } finally {
        setBusy(button, false);
      }
    };

    button.addEventListener('click', () => void run());
    void run();
    return node;
  },
};
