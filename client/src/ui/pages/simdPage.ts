import type { Catalog } from '../../api.js';
import {
  batchHeadroom,
  billModulusBits,
  expectedBill,
  HeadroomError,
  loadCatalog,
  parseQuantity,
  randomOrders,
  simdBatch,
  SIMD_PADDING_PREVIEW,
  type BatchHeadroom,
  type OrderInput,
  type SimdBatchResult,
} from '../../shop.js';
import type { Page } from '../app.js';
import {
  accountBanner,
  apiLogPanel,
  callout,
  cipherComparison,
  errorCallout,
  figure,
  notify,
  requireAccountCallout,
  setBusy,
  stepsList,
  tag,
} from '../components.js';
import { element, escapeHtml, formatMs, formatRaw, formatRupiah, formatRupiahCents, nextPaint, ref } from '../dom.js';

const EDITABLE_LIMIT = 16;
const STRIP_FILLED = 24;

const SAMPLE_2: OrderInput[] = [
  { productId: 'PROD-001', discountCode: 'DISC-COMBO10', quantity: 2 },
  { productId: 'PROD-003', discountCode: 'DISC-PCT15', quantity: 1 },
];

const SAMPLE_8: OrderInput[] = [
  ...SAMPLE_2,
  { productId: 'PROD-002', discountCode: 'NONE', quantity: 3 },
  { productId: 'PROD-004', discountCode: 'DISC-VIP20', quantity: 1 },
  { productId: 'PROD-005', discountCode: 'DISC-FIX2000', quantity: 4 },
  { productId: 'PROD-001', discountCode: 'NONE', quantity: 5 },
  { productId: 'PROD-002', discountCode: 'DISC-PCT15', quantity: 7 },
  { productId: 'PROD-003', discountCode: 'DISC-COMBO10', quantity: 10 },
];

interface DraftItem {
  productId: string;
  discountCode: string;
  quantity: string;
}

const discountShort = (code: string) => (code === 'NONE' ? 'Tanpa diskon' : code);

function slotStrip(filled: number, capacity: number): HTMLElement {
  const shown = Math.min(filled, STRIP_FILLED);
  const padShown = Math.min(capacity - filled, SIMD_PADDING_PREVIEW);
  const cells = [
    ...Array.from({ length: shown }, (_, i) => `<span class="slot is-filled" title="slot ${i}: kuantitas item ${i + 1}">${i}</span>`),
    filled > shown ? `<span class="slot-gap">+${(filled - shown).toLocaleString('id-ID')} slot terisi</span>` : '',
    ...Array.from({ length: padShown }, (_, i) => `<span class="slot" title="slot ${filled + i}: zero-padding">0</span>`),
    capacity - filled > padShown
      ? `<span class="slot-gap">+${(capacity - filled - padShown).toLocaleString('id-ID')} slot berisi 0</span>`
      : '',
  ];
  return element(`
    <div class="slot-strip-wrap">
      <div class="slot-strip">${cells.join('')}</div>
      <div class="muted small">
        ${filled.toLocaleString('id-ID')} dari ${capacity.toLocaleString('id-ID')} slot dipakai
        (${((filled / capacity) * 100).toFixed(filled / capacity < 0.01 ? 2 : 1)}%) · semuanya dalam <strong>satu</strong> ciphertext
      </div>
    </div>
  `);
}

function headroomMeter(headroom: BatchHeadroom | undefined): HTMLElement {
  if (!headroom) {
    return element('<div class="headroom muted small">Lengkapi kuantitas setiap item untuk melihat headroom modulus.</div>');
  }
  const percent = headroom.ratio * 100;
  return element(`
    <div class="headroom ${headroom.fits ? '' : 'is-over'}">
      <div class="headroom-bar"><span style="width: ${Math.min(percent, 100).toFixed(1)}%"></span></div>
      <div class="small">
        Σ |tagihan acuan| <strong>${escapeHtml(formatRupiah(headroom.sumAbs))}</strong> dari batas aman
        <strong>${escapeHtml(formatRupiah(headroom.limit))}</strong> (${percent.toFixed(percent < 1 ? 2 : 1)}%)
        ${headroom.fits ? '' : '· <strong>melebihi headroom, slot akan bergeser</strong>'}
      </div>
    </div>
  `);
}

export const simdPage: Page = {
  route: '/simd',
  title: 'SIMD Batch',
  icon: 'table-columns',
  description:
    'Bonus: mengemas kuantitas beberapa pesanan ke slot-slot satu ciphertext CKKS. Server menghitung semua tagihan sekaligus dengan dua perkalian ciphertext, lalu klien mendekripsi tagihan per slot. Saldo dan riwayat tidak berubah.',
  async render(ctx) {
    const session = ctx.manager.current;
    if (!session) return requireAccountCallout();
    const { meta } = session;
    const capacity = session.ctx.slotCount;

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
          <div class="wa-stack wa-gap-m">
            <div data-ref="strip"></div>
            <div data-ref="headroom"></div>
            <div data-ref="editor" class="wa-stack wa-gap-s"></div>
            <div class="wa-cluster wa-gap-s">
              <wa-button appearance="outlined" size="s" data-ref="add">
                <wa-icon slot="start" library="system" name="plus"></wa-icon>
                Tambah item
              </wa-button>
              <wa-button appearance="outlined" size="s" data-ref="sample2">Contoh 2 item</wa-button>
              <wa-button appearance="outlined" size="s" data-ref="sample8">Contoh 8 item</wa-button>
            </div>
            <div class="random-row">
              <wa-input data-ref="count" size="s" label="Bangkitkan batch acak" inputmode="numeric" value="64"
                hint="1 sampai ${capacity.toLocaleString('id-ID')} item (N/2 slot)."></wa-input>
              <wa-button size="s" appearance="outlined" data-ref="random">Bangkitkan</wa-button>
              <wa-button size="s" appearance="outlined" data-ref="full">Isi penuh ${capacity.toLocaleString('id-ID')} slot</wa-button>
            </div>
            <p class="muted small">
              Daftar <code>product_id</code> dan <code>discount_code</code> dikirim terbuka sesuai kontrak; semua kuantitas
              dikemas ke slot <code>0..m−1</code> dari satu ciphertext, sisa slot diisi 0.
            </p>
            <div>
              <wa-button variant="brand" data-ref="submit">
                <wa-icon slot="start" library="system" name="forward"></wa-icon>
                Packing, enkripsi &amp; hitung
              </wa-button>
            </div>
          </div>
        </wa-card>
        <div data-ref="result" class="wa-stack wa-gap-m"></div>
        <div data-ref="log"></div>
      </div>
    `);

    ref(node, 'banner').append(accountBanner(meta.user_id, meta.profile_id, meta.scale_bits));
    ref(node, 'log').append(apiLogPanel(ctx.api, ctx.onCleanup));
    const editor = ref(node, 'editor');
    const strip = ref(node, 'strip');
    const headroomHost = ref(node, 'headroom');
    const result = ref(node, 'result');
    const submit = ref(node, 'submit');
    const addButton = ref(node, 'add');
    const countInput = ref<HTMLElement & { value: string }>(node, 'count');

    let items: DraftItem[] = [];

    const draftOrders = (): OrderInput[] =>
      items.map((item, index) => {
        try {
          return { productId: item.productId, discountCode: item.discountCode, quantity: parseQuantity(item.quantity) };
        } catch (error) {
          throw new RangeError(`Item ${index + 1}: ${error instanceof Error ? error.message : String(error)}`);
        }
      });

    const updateHeadroom = () => {
      let headroom: BatchHeadroom | undefined;
      try {
        const bills = draftOrders().map((o) => {
          const product = catalog.products.find((p) => p.product_id === o.productId)!;
          const discount = catalog.discounts.find((d) => d.discount_code === o.discountCode)!;
          return expectedBill(product, discount, o.quantity);
        });
        headroom = batchHeadroom(
          { coeff_modulus_bits: session.ctx.profile.coeff_modulus_bits, scale_bits: meta.scale_bits },
          capacity,
          bills,
        );
      } catch {
        headroom = undefined;
      }
      headroomHost.replaceChildren(headroomMeter(headroom));
    };

    const toDraft = (orders: OrderInput[]): DraftItem[] =>
      orders.map((o) => ({ productId: o.productId, discountCode: o.discountCode, quantity: String(o.quantity) }));

    const productOptions = () =>
      catalog.products
        .map(
          (p) =>
            `<wa-option value="${escapeHtml(p.product_id)}">${escapeHtml(p.product_id)} · ${escapeHtml(p.name)} · ${escapeHtml(formatRupiah(p.unit_price))}</wa-option>`,
        )
        .join('');

    const discountOptions = () =>
      catalog.discounts
        .map(
          (d) =>
            `<wa-option value="${escapeHtml(d.discount_code)}">${escapeHtml(
              d.discount_code === 'NONE'
                ? 'Tanpa diskon'
                : `${d.discount_code} · ${Math.round(d.rate * 100)}%${d.fixed_cut ? ` + ${formatRupiah(d.fixed_cut)}` : ''}`,
            )}</wa-option>`,
        )
        .join('');

    const editableRow = (item: DraftItem, index: number) => {
      const row = element(`
        <div class="batch-row">
          <span class="batch-slot">slot ${index}</span>
          <wa-select size="s" value="${escapeHtml(item.productId)}" aria-label="Produk item ${index + 1}" data-ref="product">${productOptions()}</wa-select>
          <wa-select size="s" value="${escapeHtml(item.discountCode)}" aria-label="Diskon item ${index + 1}" data-ref="discount">${discountOptions()}</wa-select>
          <wa-input size="s" inputmode="numeric" value="${escapeHtml(item.quantity)}" aria-label="Kuantitas item ${index + 1}" data-ref="quantity"></wa-input>
          <wa-button size="s" appearance="plain" data-ref="remove" ${items.length <= 1 ? 'disabled' : ''}>
            <wa-icon library="system" name="xmark" label="Hapus item ${index + 1}"></wa-icon>
          </wa-button>
        </div>
      `);
      const product = ref<HTMLElement & { value: string }>(row, 'product');
      const discount = ref<HTMLElement & { value: string }>(row, 'discount');
      const quantity = ref<HTMLElement & { value: string }>(row, 'quantity');
      product.addEventListener('change', () => {
        item.productId = String(product.value);
        updateHeadroom();
      });
      discount.addEventListener('change', () => {
        item.discountCode = String(discount.value);
        updateHeadroom();
      });
      quantity.addEventListener('input', () => {
        item.quantity = String(quantity.value ?? '');
        updateHeadroom();
      });
      ref(row, 'remove').addEventListener('click', () => {
        items.splice(index, 1);
        renderEditor();
      });
      return row;
    };

    const renderEditor = () => {
      strip.replaceChildren(slotStrip(items.length, capacity));
      updateHeadroom();
      addButton.toggleAttribute('disabled', items.length >= EDITABLE_LIMIT);
      if (items.length <= EDITABLE_LIMIT) {
        editor.replaceChildren(
          element(`
            <div class="batch-row batch-head muted small">
              <span>Slot</span><span>Produk</span><span>Diskon</span><span>Kuantitas</span><span></span>
            </div>
          `),
          ...items.map(editableRow),
        );
        return;
      }
      const counts = new Map<string, number>();
      for (const item of items) counts.set(item.productId, (counts.get(item.productId) ?? 0) + 1);
      editor.replaceChildren(
        callout(
          'neutral',
          `<strong>${items.length.toLocaleString('id-ID')} item acak siap dikirim.</strong> Batch sebesar ini tidak ditampilkan sebagai formulir.
          Sebaran produk: ${[...counts]
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([id, n]) => `<code>${escapeHtml(id)}</code> × ${n}`)
            .join(', ')}.`,
          'table-columns',
        ),
      );
    };

    const load = (orders: OrderInput[]) => {
      items = toDraft(orders);
      renderEditor();
    };

    const generate = (count: number) => {
      load(randomOrders(catalog, count));
      notify(`${count.toLocaleString('id-ID')} item acak dibangkitkan.`, 'neutral');
    };

    addButton.addEventListener('click', () => {
      const last = items.at(-1);
      items.push({
        productId: last?.productId ?? catalog.products[0].product_id,
        discountCode: 'NONE',
        quantity: '1',
      });
      renderEditor();
    });
    ref(node, 'sample2').addEventListener('click', () => load(SAMPLE_2));
    ref(node, 'sample8').addEventListener('click', () => load(SAMPLE_8));
    ref(node, 'random').addEventListener('click', () => {
      const raw = String(countInput.value ?? '').trim();
      const count = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
      if (!(count >= 1 && count <= capacity)) {
        result.replaceChildren(
          errorCallout(new RangeError(`Jumlah item batch harus 1..${capacity}.`), 'Ukuran batch tidak valid'),
        );
        return;
      }
      generate(count);
    });
    ref(node, 'full').addEventListener('click', () => generate(capacity));
    load(SAMPLE_2);

    const show = (outcome: SimdBatchResult) => {
      const { response, slots } = outcome;
      const perItem = response.server_eval_ms / response.batch_size;
      const matched = slots.length - outcome.mismatchCount;

      const summary = element(`
        <div class="stat-grid">
          <wa-card><div class="figure-caption">Slot terpakai</div><div class="figure-value">${response.batch_size.toLocaleString('id-ID')} / ${response.slot_capacity.toLocaleString('id-ID')}</div></wa-card>
          <wa-card><div class="figure-caption">Slot sesuai acuan</div><div class="figure-value ${outcome.mismatchCount ? 'is-negative' : ''}">${matched.toLocaleString('id-ID')} / ${slots.length.toLocaleString('id-ID')}</div></wa-card>
          <wa-card><div class="figure-caption">Evaluasi server</div><div class="figure-value">${escapeHtml(formatMs(response.server_eval_ms))}</div><div class="muted small">≈ ${escapeHtml(formatMs(perItem))} per item</div></wa-card>
        </div>
      `);

      const plaintext = element('<div class="wa-stack wa-gap-m"></div>');
      plaintext.append(
        figure(
          'Total tagihan batch (dekripsi)',
          formatRupiahCents(outcome.totalBill),
          `acuan Σ p × q × (1 − d) − k = ${formatRupiahCents(outcome.expectedTotal)}`,
        ),
        element(`
          <div class="figure">
            <div class="figure-caption">Slot setelah batch (zero-padding)</div>
            <div class="figure-raw">
              ${outcome.padding.length
                ? outcome.padding.map((v, i) => `slot[${response.batch_size + i}] = <code>${escapeHtml(formatRaw(v))}</code>`).join('<br />')
                : 'Semua slot terpakai, tidak ada padding.'}
            </div>
          </div>
        `),
      );

      const table = element(`
        <wa-card>
          <div slot="header" class="comparison-title">Tagihan per slot</div>
          <div class="table-scroll slot-table">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Slot</th><th>Produk</th><th>Diskon</th><th class="num">q</th>
                  <th class="num">Acuan</th><th class="num">Nilai mentah</th><th class="num">Tagihan</th><th>Status</th>
                </tr>
              </thead>
              <tbody></tbody>
            </table>
          </div>
        </wa-card>
      `);
      const tbody = table.querySelector('tbody')!;
      tbody.innerHTML = slots
        .map(
          (s) => `
            <tr class="${s.check.withinTolerance ? '' : 'is-invalid'}">
              <td class="num">${s.index}</td>
              <td class="nowrap">${escapeHtml(s.product.product_id)}</td>
              <td class="nowrap">${escapeHtml(discountShort(s.discount.discount_code))}</td>
              <td class="num">${s.quantity}</td>
              <td class="num nowrap">${escapeHtml(formatRupiahCents(s.check.expected))}</td>
              <td class="num nowrap"><code>${escapeHtml(formatRaw(s.bill.raw))}</code></td>
              <td class="num nowrap">${escapeHtml(formatRupiahCents(s.bill.cents))}</td>
              <td data-slot="${s.index}"></td>
            </tr>`,
        )
        .join('');
      for (const s of slots) {
        tbody
          .querySelector(`[data-slot="${s.index}"]`)!
          .append(
            s.check.withinTolerance
              ? tag('sesuai acuan', 'success')
              : tag(`menyimpang ${formatRaw(s.check.deviation)}`, 'warning'),
          );
      }

      const children: HTMLElement[] = [];
      if (!outcome.headroom.fits) {
        children.push(
          callout(
            'danger',
            `<strong>Batch dikirim melebihi headroom modulus.</strong> Σ |tagihan| ≈ ${escapeHtml(formatRupiah(outcome.headroom.sumAbs))} melampaui batas
            ${escapeHtml(formatRupiah(outcome.headroom.limit))}. Setelah dua kali rescale modulus yang tersisa hanya ${billModulusBits(session.ctx.profile)} bit, sehingga koefisien
            polinomial melewati q/2 dan seluruh slot bergeser kelipatan 2<sup>${billModulusBits(session.ctx.profile) - meta.scale_bits}</sup>.`,
            'circle-xmark',
          ),
        );
      }
      children.push(
        callout(
          outcome.mismatchCount ? 'warning' : 'success',
          `<strong>${response.batch_size.toLocaleString('id-ID')} tagihan dihitung dalam satu evaluasi homomorfik.</strong>
          ${outcome.mismatchCount
            ? `${outcome.mismatchCount} slot menyimpang lebih dari toleransi ±${session.ctx.profile.tolerances.money_abs_tolerance}.`
            : `Semua slot berada dalam toleransi ±${session.ctx.profile.tolerances.money_abs_tolerance} dari acuan.`}
          Endpoint ini tidak mengubah saldo maupun riwayat transaksi.`,
          outcome.mismatchCount ? 'circle-question' : 'check',
        ),
        summary,
        cipherComparison(
          'Batch SIMD',
          [
            { label: 'quantities_ciphertext_b64', value: outcome.quantitiesCiphertext, direction: 'sent' },
            { label: 'bills_ciphertext_b64', value: response.bills_ciphertext_b64, direction: 'received' },
          ],
          plaintext,
        ),
        table,
        stepsList(outcome.steps, { label: 'server_eval_ms (dilaporkan server)', ms: response.server_eval_ms }),
      );
      result.replaceChildren(...children);
    };

    const overflowCallout = (error: HeadroomError, orders: OrderInput[]) => {
      const node = element(`
        <wa-callout variant="warning">
          <wa-icon slot="icon" library="system" name="circle-question"></wa-icon>
          <div class="wa-stack wa-gap-s">
            <div>
              <strong>Batch ditahan sebelum dikirim.</strong> <span data-ref="message"></span>
            </div>
            <div class="small">
              Pada profil <code>${escapeHtml(meta.profile_id)}</code> modulus yang tersisa sesudah dua perkalian tinggal ${billModulusBits(session.ctx.profile)} bit dengan scale 2<sup>${meta.scale_bits}</sup>,
              sehingga setiap koefisien hanya boleh ±2<sup>${billModulusBits(session.ctx.profile) - meta.scale_bits - 1}</sup> × scale.
              Koefisien ≈ Σ slot / ${capacity.toLocaleString('id-ID')}, jadi jumlah tagihan seluruh slot dibatasi, bukan hanya jumlah slot.
              Kurangi item atau kuantitas, atau pakai profil <code>high_precision</code>.
            </div>
            <div><wa-button size="s" appearance="outlined" variant="danger" data-ref="force">Tetap kirim (demonstrasi wrap)</wa-button></div>
          </div>
        </wa-callout>
      `);
      ref(node, 'message').textContent = error.message;
      ref(node, 'force').addEventListener('click', () => void run(orders, true));
      return node;
    };

    const run = async (orders: OrderInput[], allowOverflow = false) => {
      setBusy(submit, true);
      await nextPaint();
      try {
        const outcome = await simdBatch(session, ctx.api, catalog, orders, { allowOverflow });
        show(outcome);
        notify(`${outcome.response.batch_size.toLocaleString('id-ID')} tagihan dihitung dalam satu ciphertext.`);
      } catch (error) {
        result.replaceChildren(
          error instanceof HeadroomError ? overflowCallout(error, orders) : errorCallout(error, 'Batch SIMD gagal'),
        );
      } finally {
        setBusy(submit, false);
      }
    };

    submit.addEventListener('click', () => {
      let orders: OrderInput[];
      try {
        orders = draftOrders();
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Batch tidak valid'));
        return;
      }
      void run(orders);
    });

    return node;
  },
};
