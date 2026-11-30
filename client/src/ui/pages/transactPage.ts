import type { Catalog } from '../../api.js';
import { expectedBill, loadCatalog, parseQuantity, transact } from '../../shop.js';
import type { Page } from '../app.js';
import {
  accountBanner,
  apiLogPanel,
  balanceFigure,
  billFigure,
  callout,
  cipherComparison,
  errorCallout,
  negativeBalanceCallout,
  notify,
  requireAccountCallout,
  setBusy,
  stepsList,
} from '../components.js';
import { element, escapeHtml, formatAmount, formatDateTime, formatRupiah, formatRupiahCents, nextPaint, ref } from '../dom.js';

const REFERENCE_ORDER = { productId: 'PROD-001', discountCode: 'DISC-COMBO10', quantity: '2' };

const discountLabel = (d: Catalog['discounts'][number]) =>
  d.discount_code === 'NONE'
    ? 'Tanpa diskon'
    : `${d.discount_code} · ${Math.round(d.rate * 100)}%${d.fixed_cut ? ` + potongan ${formatRupiah(d.fixed_cut)}` : ''}`;

export const transactPage: Page = {
  route: '/transact',
  title: 'Transact',
  icon: 'forward',
  description:
    'Mengenkripsi kuantitas dan metadata pesanan di peramban. Server menghitung tagihan p × q × (1 − d) − k dengan dua perkalian ciphertext lalu mengurangi saldo, tanpa melihat kuantitas, tagihan, maupun saldo.',
  async render(ctx) {
    const session = ctx.manager.current;
    if (!session) return requireAccountCallout();
    const { meta } = session;
    const tolerances = session.ctx.profile.tolerances;

    let catalog: Catalog;
    try {
      catalog = await loadCatalog(ctx.api);
    } catch (error) {
      return errorCallout(error, 'Katalog tidak dapat dimuat');
    }

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <wa-card>
          <div slot="header" data-ref="banner"></div>
          <form data-ref="form" class="wa-stack wa-gap-m" novalidate>
            <div class="form-grid">
              <wa-select name="product_id" label="Produk" value="${escapeHtml(catalog.products[0]?.product_id ?? '')}">
                ${catalog.products
                  .map(
                    (p) =>
                      `<wa-option value="${escapeHtml(p.product_id)}">${escapeHtml(p.product_id)} · ${escapeHtml(p.name)} · ${escapeHtml(formatRupiah(p.unit_price))}</wa-option>`,
                  )
                  .join('')}
              </wa-select>
              <wa-select name="discount_code" label="Kode diskon" value="NONE">
                ${catalog.discounts
                  .map((d) => `<wa-option value="${escapeHtml(d.discount_code)}">${escapeHtml(discountLabel(d))}</wa-option>`)
                  .join('')}
              </wa-select>
              <wa-input name="quantity" label="Kuantitas" inputmode="numeric" autocomplete="off" value="1" required
                hint="Bilangan bulat positif; dienkripsi sebelum dikirim."></wa-input>
              <div data-ref="estimate" class="estimate"></div>
            </div>
            <p class="muted small">
              <code>product_id</code> dan <code>discount_code</code> dikirim terbuka sesuai kontrak karena katalog bersifat publik.
              Kuantitas, tagihan, dan saldo hanya berpindah dalam bentuk ciphertext.
            </p>
            <div class="wa-cluster wa-gap-s">
              <wa-button type="submit" variant="brand" data-ref="submit">
                <wa-icon slot="start" library="system" name="forward"></wa-icon>
                Enkripsi &amp; bayar
              </wa-button>
              <wa-button appearance="outlined" data-ref="reference">Isi contoh acuan (22.000)</wa-button>
            </div>
          </form>
        </wa-card>
        <div data-ref="result" class="wa-stack wa-gap-m"></div>
        <div data-ref="log"></div>
      </div>
    `);

    ref(node, 'banner').append(accountBanner(meta.user_id, meta.profile_id, meta.scale_bits));
    ref(node, 'log').append(apiLogPanel(ctx.api, ctx.onCleanup));
    const form = ref<HTMLFormElement>(node, 'form');
    const productSelect = form.querySelector<HTMLElement & { value: string }>('wa-select[name="product_id"]')!;
    const discountSelect = form.querySelector<HTMLElement & { value: string }>('wa-select[name="discount_code"]')!;
    const quantityInput = form.querySelector('wa-input')!;
    const submit = ref(node, 'submit');
    const result = ref(node, 'result');
    const estimate = ref(node, 'estimate');
    const selection = { productId: catalog.products[0]?.product_id ?? '', discountCode: 'NONE' };

    const updateEstimate = () => {
      const product = catalog.products.find((p) => p.product_id === selection.productId);
      const discount = catalog.discounts.find((d) => d.discount_code === selection.discountCode);
      let quantity: number | undefined;
      try {
        quantity = parseQuantity(String(quantityInput.value ?? ''));
      } catch {
        quantity = undefined;
      }
      if (!product || !discount || quantity === undefined) {
        estimate.innerHTML = '<span class="muted small">Lengkapi pesanan untuk melihat perkiraan tagihan.</span>';
        return;
      }
      estimate.innerHTML = `
        <div class="figure-caption">Perkiraan tagihan (dihitung lokal dari katalog publik)</div>
        <div class="estimate-value">${escapeHtml(formatRupiahCents(expectedBill(product, discount, quantity)))}</div>
        <code class="small">${escapeHtml(formatAmount(product.unit_price))} × ${quantity} × (1 − ${discount.rate}) − ${escapeHtml(formatAmount(discount.fixed_cut))}</code>
      `;
    };

    productSelect.addEventListener('change', () => {
      selection.productId = String(productSelect.value);
      updateEstimate();
    });
    discountSelect.addEventListener('change', () => {
      selection.discountCode = String(discountSelect.value);
      updateEstimate();
    });
    quantityInput.addEventListener('input', updateEstimate);
    ref(node, 'reference').addEventListener('click', () => {
      productSelect.value = selection.productId = REFERENCE_ORDER.productId;
      discountSelect.value = selection.discountCode = REFERENCE_ORDER.discountCode;
      quantityInput.value = REFERENCE_ORDER.quantity;
      updateEstimate();
    });
    updateEstimate();
    requestAnimationFrame(updateEstimate);

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      let quantity: number;
      try {
        quantity = parseQuantity(String(quantityInput.value ?? ''));
        quantityInput.setCustomValidity('');
      } catch (error) {
        quantityInput.setCustomValidity(error instanceof Error ? error.message : String(error));
        quantityInput.reportValidity();
        return;
      }

      setBusy(submit, true);
      await nextPaint();
      try {
        const outcome = await transact(session, ctx.api, catalog, {
          productId: selection.productId,
          discountCode: selection.discountCode,
          quantity,
        });
        const { response, balance } = outcome;
        const plaintext = element('<div class="wa-stack wa-gap-m"></div>');
        plaintext.append(
          billFigure(outcome.bill, outcome.check, 'Tagihan hasil dekripsi'),
          balanceFigure(balance, 'Saldo terbaru hasil dekripsi'),
        );
        const children: HTMLElement[] = [
          callout(
            'success',
            `<strong>Transaksi tercatat.</strong> <code>${escapeHtml(response.tx_id)}</code> · ${escapeHtml(outcome.product.name)} × ${outcome.quantity} · ${escapeHtml(discountLabel(outcome.discount))} · ${escapeHtml(formatDateTime(response.created_at))}. <a href="#/riwayat">Lihat riwayat</a>`,
            'check',
          ),
        ];
        if (balance.negative) {
          children.push(negativeBalanceCallout(balance.raw, tolerances.negative_balance_threshold, meta.profile_id));
        }
        children.push(
          cipherComparison(
            'Transaksi',
            [
              { label: 'quantity_ciphertext_b64', value: outcome.quantityCiphertext, direction: 'sent' },
              { label: 'metadata_ciphertext_b64', value: outcome.metadataCiphertext, direction: 'sent' },
              { label: 'bill_ciphertext_b64', value: response.bill_ciphertext_b64, direction: 'received' },
              { label: 'balance_ciphertext_b64', value: response.balance_ciphertext_b64, direction: 'received' },
            ],
            plaintext,
          ),
          stepsList(outcome.steps, { label: 'server_eval_ms (dilaporkan server)', ms: response.server_eval_ms }),
        );
        result.replaceChildren(...children);
        notify(`Transaksi ${response.tx_id} berhasil.`);
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Transaksi gagal'));
      } finally {
        setBusy(submit, false);
      }
    });

    return node;
  },
};
