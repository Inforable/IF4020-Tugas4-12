import { USER_ID_PATTERN } from '../../crypto/keyfiles.js';
import { activateAccount } from '../../wallet.js';
import type { Page } from '../app.js';
import {
  apiLogPanel,
  balanceFigure,
  callout,
  cipherComparison,
  errorCallout,
  notify,
  setBusy,
  stepsList,
} from '../components.js';
import { element, escapeHtml, formatDateTime, nextPaint, ref } from '../dom.js';

export const activatePage: Page = {
  route: '/activate',
  title: 'Activate',
  icon: 'plus',
  description:
    'Membangkitkan pasangan kunci CKKS di peramban, mengenkripsi saldo awal 0, lalu mendaftarkan parameter publik, public key, dan relinearization key ke server.',
  render(ctx) {
    const { manager, api, config } = ctx;
    const profiles = Object.values(config.profiles);

    const node = element(`
      <div class="wa-stack wa-gap-l">
        <wa-card>
          <form data-ref="form" class="wa-stack wa-gap-m" novalidate>
            <div class="form-grid">
              <wa-input
                name="user_id"
                label="user_id"
                required
                maxlength="64"
                autocomplete="off"
                hint="1 sampai 64 karakter: huruf, angka, _ atau -"
              ></wa-input>
              <wa-select name="profile_id" label="Profil parameter CKKS" value="${escapeHtml(config.default_profile)}">
                ${profiles
                  .map(
                    (p) =>
                      `<wa-option value="${escapeHtml(p.profile_id)}">${escapeHtml(p.profile_id)} · N = ${p.poly_modulus_degree}, Δ = 2^${p.scale_bits}</wa-option>`,
                  )
                  .join('')}
              </wa-select>
            </div>
            <div data-ref="profile-info" class="profile-info"></div>
            <div class="wa-cluster wa-gap-s">
              <wa-button type="submit" variant="brand" data-ref="submit">
                <wa-icon slot="start" library="system" name="plus"></wa-icon>
                Bangkitkan kunci &amp; aktivasi
              </wa-button>
              <span class="muted small" data-ref="reuse"></span>
            </div>
          </form>
        </wa-card>
        <div data-ref="result" class="wa-stack wa-gap-m"></div>
        <div data-ref="log"></div>
      </div>
    `);

    const form = ref<HTMLFormElement>(node, 'form');
    const userInput = form.querySelector('wa-input')!;
    const profileSelect = form.querySelector('wa-select')!;
    const submit = ref(node, 'submit');
    const result = ref(node, 'result');
    const reuseHint = ref(node, 'reuse');
    ref(node, 'log').append(apiLogPanel(api, ctx.onCleanup));

    const showProfile = () => {
      const p = config.profiles[String(profileSelect.value)];
      ref(node, 'profile-info').innerHTML = p
        ? `<code>coeff_modulus = [${p.coeff_modulus_bits.join(', ')}]</code> · total ${p.total_coeff_modulus_bits} bit (batas tc128: ${p.max_allowed_bits_tc128}) · ${p.slot_count} slot · kedalaman ${p.max_mult_depth} · toleransi uang ±${p.tolerances.money_abs_tolerance}`
        : '';
    };

    const checkLocal = async () => {
      const userId = String(userInput.value ?? '').trim();
      if (!USER_ID_PATTERN.test(userId)) {
        reuseHint.textContent = '';
        return;
      }
      const existing = await manager.find(userId);
      reuseHint.textContent = existing
        ? `Kunci lokal "${userId}" (${existing.meta.profile_id}) sudah ada dan akan dipakai ulang tanpa keygen baru.`
        : '';
    };

    profileSelect.addEventListener('change', showProfile);
    userInput.addEventListener('input', () => void checkLocal());
    showProfile();

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const userId = String(userInput.value ?? '').trim();
      const profileId = String(profileSelect.value);
      if (!USER_ID_PATTERN.test(userId)) {
        userInput.setCustomValidity('user_id harus 1 sampai 64 karakter: huruf, angka, _ atau -.');
        userInput.reportValidity();
        return;
      }
      userInput.setCustomValidity('');

      setBusy(submit, true);
      result.replaceChildren(callout('neutral', 'Membangkitkan kunci dan mengenkripsi saldo awal… (profil high_precision butuh beberapa detik)', 'clock'));
      await nextPaint();
      try {
        const outcome = await activateAccount(manager, api, userId, profileId);
        ctx.accountChanged();
        const { response, balance } = outcome;
        result.replaceChildren(
          callout(
            'success',
            `<strong>Akun ${escapeHtml(response.user_id)} aktif.</strong> Status <code>${escapeHtml(response.status)}</code>, profil <code>${escapeHtml(response.profile_id)}</code>, Δ = 2^${response.scale_bits}, diaktifkan ${escapeHtml(formatDateTime(response.activated_at))}.${outcome.reusedLocalKeys ? ' Kunci lokal yang sudah ada dipakai ulang.' : ' Kunci baru tersimpan di perangkat ini; ekspor cadangannya di halaman Akun &amp; Kunci.'}`,
            'check',
          ),
          cipherComparison(
            'Saldo awal (skenario U01)',
            [
              { label: 'initial_balance_ciphertext_b64', value: outcome.sentCiphertext, direction: 'sent' },
              { label: 'balance_ciphertext_b64', value: response.balance_ciphertext_b64, direction: 'received' },
            ],
            balanceFigure(balance, 'Saldo awal hasil dekripsi'),
          ),
          stepsList(outcome.steps),
        );
        notify(`Akun ${response.user_id} berhasil diaktifkan.`);
        form.reset();
        reuseHint.textContent = '';
      } catch (error) {
        result.replaceChildren(errorCallout(error, 'Aktivasi gagal'));
      } finally {
        setBusy(submit, false);
      }
    });

    return node;
  },
};
