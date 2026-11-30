import { checkBalance } from '../../wallet.js';
import type { Page } from '../app.js';
import {
  accountBanner,
  apiLogPanel,
  balanceFigure,
  callout,
  cipherComparison,
  errorCallout,
  requireAccountCallout,
  setBusy,
  stepsList,
} from '../components.js';
import { element, formatRaw, nextPaint, ref } from '../dom.js';

export const balancePage: Page = {
  route: '/saldo',
  title: 'CheckBalance',
  icon: 'eye',
  description:
    'Mengambil ciphertext saldo terkini dari server, lalu mendekripsinya di peramban dengan secret key akun aktif.',
  render(ctx) {
    const session = ctx.manager.current;
    if (!session) return requireAccountCallout();
    const { meta } = session;
    const tolerances = session.ctx.profile.tolerances;

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <wa-card>
          <div class="toolbar">
            <div data-ref="banner"></div>
            <wa-button variant="brand" data-ref="refresh">
              <wa-icon slot="start" library="system" name="eye"></wa-icon>
              Periksa saldo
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

    const run = async () => {
      setBusy(button, true);
      await nextPaint();
      try {
        const outcome = await checkBalance(session, ctx.api);
        const { balance } = outcome;
        const children: HTMLElement[] = [];
        if (balance.negative) {
          children.push(
            callout(
              'danger',
              `<strong>Saldo negatif.</strong> slot[0] = <code>${formatRaw(balance.raw)}</code> berada di bawah ambang <code>${tolerances.negative_balance_threshold}</code> profil ${meta.profile_id}. Server tidak dapat menolak transaksi karena tidak pernah melihat nilai saldo (skenario U06).`,
              'circle-xmark',
            ),
          );
        }
        children.push(
          cipherComparison(
            'Saldo terkini',
            [{ label: 'balance_ciphertext_b64', value: outcome.response.balance_ciphertext_b64, direction: 'received' }],
            balanceFigure(balance, 'Saldo hasil dekripsi'),
          ),
          stepsList(outcome.steps),
        );
        result.replaceChildren(...children);
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Gagal memeriksa saldo'));
      } finally {
        setBusy(button, false);
      }
    };

    button.addEventListener('click', () => void run());
    void run();
    return node;
  },
};
