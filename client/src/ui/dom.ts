const ESCAPES: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function escapeHtml(value: unknown): string {
  return String(value).replace(/[&<>"']/g, (c) => ESCAPES[c]);
}

export function fragment(markup: string): DocumentFragment {
  const template = document.createElement('template');
  template.innerHTML = markup.trim();
  return template.content;
}

export function element<T extends Element = HTMLElement>(markup: string): T {
  return fragment(markup).firstElementChild as T;
}

export function ref<T extends Element = HTMLElement>(root: ParentNode, name: string): T {
  const found = root.querySelector<T>(`[data-ref="${name}"]`);
  if (!found) throw new Error(`Elemen data-ref="${name}" tidak ditemukan.`);
  return found;
}

const rupiah = new Intl.NumberFormat('id-ID', { style: 'currency', currency: 'IDR', maximumFractionDigits: 0 });
const decimal = new Intl.NumberFormat('id-ID', { maximumFractionDigits: 6, minimumFractionDigits: 6 });
const plain = new Intl.NumberFormat('id-ID', { maximumFractionDigits: 6 });

const rupiahCents = new Intl.NumberFormat('id-ID', { style: 'currency', currency: 'IDR', maximumFractionDigits: 2 });

export const formatRupiah = (value: number) => rupiah.format(Math.round(value) || 0);
export const formatRupiahCents = (value: number) => rupiahCents.format(Math.round(value * 100) / 100 || 0);
export const formatRaw = (value: number) => decimal.format(value);
export const formatAmount = (value: number) => plain.format(value);
export const formatMs = (ms: number) => `${ms < 10 ? ms.toFixed(2) : ms.toFixed(0)} ms`;
export const formatDateTime = (iso: string) =>
  new Date(iso).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'medium' });

export function nextPaint(): Promise<void> {
  return new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
