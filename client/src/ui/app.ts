import type { AccountManager } from '../accounts.js';
import type { ApiClient } from '../api.js';
import type { CkksProfilesConfig } from '../config.js';
import { element, escapeHtml, ref } from './dom.js';

export interface AppContext {
  manager: AccountManager;
  api: ApiClient;
  config: CkksProfilesConfig;
  accountChanged(): void;
  navigate(route: string): void;
  onCleanup(dispose: () => void): void;
}

export interface Page {
  route: string;
  title: string;
  icon: string;
  description: string;
  render(ctx: AppContext): HTMLElement | Promise<HTMLElement>;
}

export interface AppOptions {
  manager: AccountManager;
  api: ApiClient;
  config: CkksProfilesConfig;
  pages: Page[];
}

export function mountApp(root: HTMLElement, options: AppOptions): void {
  const { manager, api, config, pages } = options;

  root.replaceChildren(
    element(`
      <wa-page mobile-breakpoint="920">
        <header slot="header" class="app-header">
          <wa-button data-toggle-nav appearance="plain" size="s" class="nav-toggle">
            <wa-icon library="system" name="bars" label="Menu"></wa-icon>
          </wa-button>
          <a class="brand" href="#/">
            <span class="brand-mark">FHE</span>
            <span class="brand-text">
              <strong>Toko Daring</strong>
              <small>CKKS · Microsoft SEAL ${escapeHtml(config.library.upstream_seal_version)}</small>
            </span>
          </a>
          <div class="header-status wa-cluster wa-gap-s">
            <wa-tag data-ref="account" size="s" pill></wa-tag>
            <wa-tag data-ref="server" size="s" pill></wa-tag>
          </div>
        </header>
        <nav slot="navigation" class="app-nav" data-ref="nav"></nav>
        <div slot="navigation-footer" class="nav-footer">
          Secret key hanya disimpan di perangkat ini dan tidak pernah dikirim ke server.
        </div>
        <main data-ref="view" class="view"></main>
      </wa-page>
    `),
    element('<wa-toast placement="bottom-end"></wa-toast>'),
  );

  const nav = ref(root, 'nav');
  const view = ref(root, 'view');
  const accountTag = ref(root, 'account');
  const serverTag = ref(root, 'server');
  let cleanups: (() => void)[] = [];
  let renderToken = 0;

  nav.append(
    ...pages.map((page) =>
      element(`
        <a href="#${page.route}" data-route="${page.route}" data-drawer="close" class="nav-link">
          <wa-icon library="system" name="${page.icon}"></wa-icon>
          <span>${escapeHtml(page.title)}</span>
        </a>
      `),
    ),
  );

  const updateAccountTag = () => {
    const meta = manager.current?.meta;
    accountTag.setAttribute('variant', meta ? 'brand' : 'neutral');
    accountTag.textContent = meta ? `Akun: ${meta.user_id}` : 'Belum ada akun aktif';
  };

  const checkServer = async () => {
    try {
      const { status } = await api.health();
      serverTag.setAttribute('variant', status === 'ok' ? 'success' : 'warning');
      serverTag.textContent = `Server ${status}`;
    } catch {
      serverTag.setAttribute('variant', 'danger');
      serverTag.textContent = 'Server tidak terhubung';
    }
  };

  const currentRoute = () => {
    const hash = location.hash.replace(/^#/, '');
    if (pages.some((p) => p.route === hash)) return hash;
    return manager.current ? '/saldo' : '/activate';
  };

  const render = async () => {
    const token = ++renderToken;
    for (const dispose of cleanups) dispose();
    cleanups = [];
    const route = currentRoute();
    const page = pages.find((p) => p.route === route)!;
    for (const link of nav.querySelectorAll<HTMLElement>('[data-route]')) {
      link.classList.toggle('is-active', link.dataset.route === route);
    }
    document.title = `${page.title} · Toko Daring FHE`;

    const ctx: AppContext = {
      manager,
      api,
      config,
      accountChanged: updateAccountTag,
      navigate: (target) => {
        if (location.hash === `#${target}`) void render();
        else location.hash = target;
      },
      onCleanup: (dispose) => cleanups.push(dispose),
    };

    const body = await page.render(ctx);
    if (token !== renderToken) return;
    view.replaceChildren(
      element(`
        <header class="view-header">
          <h1>${escapeHtml(page.title)}</h1>
          <p>${escapeHtml(page.description)}</p>
        </header>
      `),
      body,
    );
  };

  window.addEventListener('hashchange', () => void render());
  updateAccountTag();
  void checkServer();
  const timer = setInterval(() => void checkServer(), 15000);
  window.addEventListener('pagehide', () => clearInterval(timer));
  void render();
}
