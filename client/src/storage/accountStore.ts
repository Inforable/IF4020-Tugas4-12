import type { AccountKeyBundle, AccountMeta } from '../crypto/keyfiles.js';

const DB_NAME = 'fhe-toko-daring';
const DB_VERSION = 1;
const ACCOUNTS = 'accounts';
const SETTINGS = 'settings';
const ACTIVE_KEY = 'active_user_id';
const OPEN_TIMEOUT_MS = 3000;

export interface StoredAccount extends AccountKeyBundle {
  user_id: string;
  created_at: string;
}

export interface AccountSummary extends AccountMeta {
  created_at: string;
}

export interface AccountStore {
  readonly persistent: boolean;
  list(): Promise<AccountSummary[]>;
  get(userId: string): Promise<StoredAccount | undefined>;
  put(account: StoredAccount): Promise<void>;
  remove(userId: string): Promise<void>;
  getActive(): Promise<string | undefined>;
  setActive(userId: string | undefined): Promise<void>;
  close(): void;
}

export function toStoredAccount(bundle: AccountKeyBundle, createdAt = new Date().toISOString()): StoredAccount {
  return { ...bundle, user_id: bundle.meta.user_id, created_at: createdAt };
}

const summarize = (a: StoredAccount): AccountSummary => ({ ...a.meta, created_at: a.created_at });
const byCreatedAt = (a: AccountSummary, b: AccountSummary) => a.created_at.localeCompare(b.created_at);

export async function openAccountStore(
  factory: IDBFactory | undefined = globalThis.indexedDB,
  timeoutMs = OPEN_TIMEOUT_MS,
): Promise<AccountStore> {
  if (!factory) return createMemoryStore();
  try {
    return createIndexedDbStore(await openDatabase(factory, timeoutMs));
  } catch {
    return createMemoryStore();
  }
}

function openDatabase(factory: IDBFactory, timeoutMs: number): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (error: unknown, db?: IDBDatabase) => {
      if (settled) {
        db?.close();
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (db) resolve(db);
      else reject(error);
    };
    const timer = setTimeout(() => finish(new Error('IndexedDB tidak merespons.')), timeoutMs);

    const request = factory.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(ACCOUNTS)) db.createObjectStore(ACCOUNTS, { keyPath: 'user_id' });
      if (!db.objectStoreNames.contains(SETTINGS)) db.createObjectStore(SETTINGS);
    };
    request.onsuccess = () => finish(undefined, request.result);
    request.onerror = () => finish(request.error);
    request.onblocked = () => finish(new Error('IndexedDB diblokir oleh tab lain.'));
  });
}

function createIndexedDbStore(db: IDBDatabase): AccountStore {
  const run = <T>(store: string, mode: IDBTransactionMode, op: (s: IDBObjectStore) => IDBRequest<T>) =>
    new Promise<T>((resolve, reject) => {
      const tx = db.transaction(store, mode);
      const request = op(tx.objectStore(store));
      tx.oncomplete = () => resolve(request.result);
      tx.onerror = () => reject(tx.error ?? request.error);
      tx.onabort = () => reject(tx.error ?? new Error('Transaksi IndexedDB dibatalkan.'));
    });

  return {
    persistent: true,
    async list() {
      const all = await run<StoredAccount[]>(ACCOUNTS, 'readonly', (s) => s.getAll());
      return all.map(summarize).sort(byCreatedAt);
    },
    get: (userId) => run<StoredAccount | undefined>(ACCOUNTS, 'readonly', (s) => s.get(userId)),
    async put(account) {
      await run(ACCOUNTS, 'readwrite', (s) => s.put(account));
    },
    async remove(userId) {
      await run(ACCOUNTS, 'readwrite', (s) => s.delete(userId));
      if ((await this.getActive()) === userId) await this.setActive(undefined);
    },
    getActive: () => run<string | undefined>(SETTINGS, 'readonly', (s) => s.get(ACTIVE_KEY)),
    async setActive(userId) {
      if (userId === undefined) await run(SETTINGS, 'readwrite', (s) => s.delete(ACTIVE_KEY));
      else await run(SETTINGS, 'readwrite', (s) => s.put(userId, ACTIVE_KEY));
    },
    close: () => db.close(),
  };
}

function createMemoryStore(): AccountStore {
  const accounts = new Map<string, StoredAccount>();
  let active: string | undefined;
  return {
    persistent: false,
    list: async () => [...accounts.values()].map(summarize).sort(byCreatedAt),
    get: async (userId) => accounts.get(userId),
    put: async (account) => {
      accounts.set(account.user_id, account);
    },
    remove: async (userId) => {
      accounts.delete(userId);
      if (active === userId) active = undefined;
    },
    getActive: async () => active,
    setActive: async (userId) => {
      active = userId;
    },
    close: () => undefined,
  };
}
