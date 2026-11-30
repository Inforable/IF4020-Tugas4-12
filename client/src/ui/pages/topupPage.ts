import { parseAmount, topup, type TopupResult } from '../../wallet.js';
import type { Page } from '../app.js';
import {
  accountBanner,
  apiLogPanel,
  balanceFigure,
  cipherComparison,
  errorCallout,
  figure,
  notify,
  requireAccountCallout,
  setBusy,
  stepsList,
} from '../components.js';
import { element, escapeHtml, formatAmount, formatMs, formatRaw, formatRupiahCents, nextPaint, ref } from '../dom.js';

const QUICK_AMOUNTS = [10000, 50000, 100000, 12500.75];
const history = new Map<string, { at: string; result: TopupResult }[]>();

export const topupPage: Page = {
  route: '/topup',
  title: 'Topup',
  icon: 'upload',
  description:
    'Mengenkripsi nominal pengisian di peramban; server menjumlahkan ciphertext nominal ke ciphertext saldo tanpa pernah melihat nilainya.',
  render(ctx) {
    const session = ctx.manager.current;
    if (!session) return requireAccountCallout();
    const { meta } = session;

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <wa-card>
          <div slot="header" data-ref="banner"></div>
          <form data-ref="form" class="wa-stack wa-gap-m" novalidate>
            <wa-input
              name="amount"
              label="Nominal topup (Rp)"
              inputmode="decimal"
              autocomplete="off"
              placeholder="contoh: 100000 atau 12500.75"
              hint="Boleh bilangan bulat maupun desimal (gunakan titik atau koma)."
              required
            ></wa-input>
            <div class="wa-cluster wa-gap-xs" data-ref="quick"></div>
            <div>
              <wa-button type="submit" variant="brand" data-ref="submit">
                <wa-icon slot="start" library="system" name="upload"></wa-icon>
                Enkripsi &amp; topup
              </wa-button>
            </div>
          </form>
        </wa-card>
        <div data-ref="result" class="wa-stack wa-gap-m"></div>
        <wa-card data-ref="history-card">
          <div slot="header" class="comparison-title">Riwayat topup sesi ini (skenario U04)</div>
          <div data-ref="history"></div>
        </wa-card>
        <div data-ref="log"></div>
      </div>
    `);

    ref(node, 'banner').append(accountBanner(meta.user_id, meta.profile_id, meta.scale_bits));
    ref(node, 'log').append(apiLogPanel(ctx.api, ctx.onCleanup));
    const form = ref<HTMLFormElement>(node, 'form');
    const input = form.querySelector('wa-input')!;
    const submit = ref(node, 'submit');
    const result = ref(node, 'result');
    const entries = history.get(meta.user_id) ?? [];
    history.set(meta.user_id, entries);

    for (const amount of QUICK_AMOUNTS) {
      const chip = element(`<wa-button size="s" appearance="outlined" pill>${escapeHtml(formatAmount(amount))}</wa-button>`);
      chip.addEventListener('click', () => {
        input.value = String(amount);
        input.focus();
      });
      ref(node, 'quick').append(chip);
    }

    const renderHistory = () => {
      const container = ref(node, 'history');
      if (entries.length === 0) {
        container.innerHTML = '<p class="muted small">Belum ada topup pada sesi ini.</p>';
        return;
      }
      container.innerHTML = `
        <div class="table-scroll">
          <table class="data-table">
            <thead><tr><th>#</th><th>Waktu</th><th class="num">Nominal</th><th class="num">Saldo setelah (mentah)</th><th class="num">Saldo (Rp)</th><th class="num">Evaluasi server</th></tr></thead>
            <tbody>
              ${entries
                .map(
                  ({ at, result: r }, i) => `
                    <tr>
                      <td>${i + 1}</td>
                      <td>${escapeHtml(new Date(at).toLocaleTimeString('id-ID'))}</td>
                      <td class="num">${escapeHtml(formatAmount(r.amount))}</td>
                      <td class="num"><code>${escapeHtml(formatRaw(r.balance.raw))}</code></td>
                      <td class="num">${escapeHtml(formatRupiahCents(r.balance.cents))}</td>
                      <td class="num">${escapeHtml(formatMs(r.response.server_eval_ms))}</td>
                    </tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>
      `;
    };

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      let amount: number;
      try {
        amount = parseAmount(String(input.value ?? ''));
        input.setCustomValidity('');
      } catch (error) {
        input.setCustomValidity(error instanceof Error ? error.message : String(error));
        input.reportValidity();
        return;
      }

      setBusy(submit, true);
      await nextPaint();
      try {
        const outcome = await topup(session, ctx.api, amount);
        entries.push({ at: new Date().toISOString(), result: outcome });
        const plaintext = element('<div class="wa-stack wa-gap-m"></div>');
        plaintext.append(
          figure('Nominal yang dienkripsi', formatAmount(outcome.amount), `Rp ${formatAmount(outcome.amount)}`),
          balanceFigure(outcome.balance, 'Saldo baru hasil dekripsi'),
        );
        result.replaceChildren(
          cipherComparison(
            'Topup',
            [
              { label: 'amount_ciphertext_b64', value: outcome.sentCiphertext, direction: 'sent' },
              { label: 'balance_ciphertext_b64', value: outcome.response.balance_ciphertext_b64, direction: 'received' },
            ],
            plaintext,
          ),
          stepsList(outcome.steps, { label: 'server_eval_ms (dilaporkan server)', ms: outcome.response.server_eval_ms }),
        );
        renderHistory();
        notify(`Topup ${formatAmount(amount)} berhasil.`);
        form.reset();
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Topup gagal'));
      } finally {
        setBusy(submit, false);
      }
    });

    renderHistory();
    return node;
  },
};
