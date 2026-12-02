import './ui/webawesome';
import './style.css';
import { AccountManager } from './accounts';
import { ApiClient } from './api';
import { CKKS_CONFIG } from './config';
import { API_BASE_URL } from './env';
import { openAccountStore } from './storage/accountStore';
import { mountApp } from './ui/app';
import { accountsPage } from './ui/pages/accountsPage';
import { activatePage } from './ui/pages/activatePage';
import { balancePage } from './ui/pages/balancePage';
import { historyPage } from './ui/pages/historyPage';
import { simdPage } from './ui/pages/simdPage';
import { statusPage } from './ui/pages/statusPage';
import { topupPage } from './ui/pages/topupPage';
import { transactPage } from './ui/pages/transactPage';
import { followSystemTheme } from './ui/webawesome';

followSystemTheme();

const api = new ApiClient(API_BASE_URL);
const manager = new AccountManager(await openAccountStore(), CKKS_CONFIG.profiles);
await manager.restoreSelection();

mountApp(document.querySelector<HTMLElement>('#app')!, {
  manager,
  api,
  config: CKKS_CONFIG,
  pages: [activatePage, balancePage, topupPage, transactPage, historyPage, simdPage, accountsPage, statusPage],
});
