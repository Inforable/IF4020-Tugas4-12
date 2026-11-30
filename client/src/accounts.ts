import { createCodec, type Codec } from './crypto/codec.js';
import { createContext } from './crypto/context.js';
import {
  bundleToFiles,
  exportKeyBundle,
  filesToBundle,
  openKeyBundle,
  validateUserId,
  type AccountKeyBundle,
  type AccountMeta,
  type OpenedAccount,
} from './crypto/keyfiles.js';
import { generateKeys } from './crypto/keys.js';
import type { CkksProfile } from './crypto/types.js';
import { toStoredAccount, type AccountStore, type AccountSummary } from './storage/accountStore.js';
import { createZip, readZip, type ZipEntry } from './storage/zip.js';

export interface AccountSession extends OpenedAccount {
  codec: Codec;
}

export class AccountManager {
  private session: AccountSession | undefined;

  constructor(
    private readonly store: AccountStore,
    private readonly profiles: Readonly<Record<string, CkksProfile>>,
  ) {}

  get persistent(): boolean {
    return this.store.persistent;
  }

  get current(): AccountSession | undefined {
    return this.session;
  }

  list(): Promise<AccountSummary[]> {
    return this.store.list();
  }

  async create(userId: string, profileId: string): Promise<AccountMeta> {
    const bundle = await this.draft(userId, profileId);
    await this.save(bundle);
    return bundle.meta;
  }

  async draft(userId: string, profileId: string): Promise<AccountKeyBundle> {
    validateUserId(userId);
    const profile = this.profiles[profileId];
    if (!profile) throw new Error(`Profil "${profileId}" tidak dikenal.`);
    if (await this.store.get(userId)) throw new Error(`Akun "${userId}" sudah ada di perangkat ini.`);

    const ctx = await createContext(profile);
    try {
      const keys = generateKeys(ctx);
      try {
        return exportKeyBundle(ctx, keys, userId);
      } finally {
        keys.dispose();
      }
    } finally {
      ctx.dispose();
    }
  }

  async save(bundle: AccountKeyBundle): Promise<void> {
    if (await this.store.get(bundle.meta.user_id)) {
      throw new Error(`Akun "${bundle.meta.user_id}" sudah ada di perangkat ini.`);
    }
    await this.store.put(toStoredAccount(bundle));
  }

  find(userId: string): Promise<AccountKeyBundle | undefined> {
    return this.store.get(userId);
  }

  async import(entries: readonly ZipEntry[]): Promise<AccountMeta> {
    const files =
      entries.length === 1 && entries[0].name.toLowerCase().endsWith('.zip')
        ? await readZip(entries[0].data)
        : new Map(entries.map((e) => [e.name.split(/[\\/]/).pop()!, e.data]));
    const bundle = filesToBundle(files);

    const opened = await openKeyBundle(bundle, this.profiles);
    opened.dispose();

    const existing = await this.store.get(bundle.meta.user_id);
    if (existing && !sameBytes(existing.publicKey, bundle.publicKey)) {
      throw new Error(
        `Akun "${bundle.meta.user_id}" sudah ada dengan kunci berbeda. Hapus akun lokal tersebut sebelum mengimpor.`,
      );
    }
    await this.store.put(toStoredAccount(bundle, existing?.created_at));
    return bundle.meta;
  }

  async exportZip(userId: string): Promise<Uint8Array> {
    const bundle = await this.requireBundle(userId);
    return createZip([...bundleToFiles(bundle)].map(([name, data]) => ({ name, data })));
  }

  async exportFiles(userId: string): Promise<ZipEntry[]> {
    const bundle = await this.requireBundle(userId);
    return [...bundleToFiles(bundle)].map(([name, data]) => ({ name, data }));
  }

  async select(userId: string): Promise<AccountSession> {
    if (this.session?.meta.user_id === userId) return this.session;
    return this.use(await this.open(await this.requireBundle(userId)));
  }

  async open(bundle: AccountKeyBundle): Promise<AccountSession> {
    const opened = await openKeyBundle(bundle, this.profiles);
    const codec = createCodec(opened.ctx, opened.keys);
    return {
      ...opened,
      codec,
      dispose() {
        codec.dispose();
        opened.dispose();
      },
    };
  }

  async use(session: AccountSession): Promise<AccountSession> {
    if (this.session !== session) {
      this.closeSession();
      this.session = session;
    }
    await this.store.setActive(session.meta.user_id);
    return session;
  }

  async restoreSelection(): Promise<AccountSession | undefined> {
    const userId = await this.store.getActive();
    if (!userId) return undefined;
    try {
      return await this.select(userId);
    } catch {
      await this.store.setActive(undefined);
      return undefined;
    }
  }

  async clearSelection(): Promise<void> {
    this.closeSession();
    await this.store.setActive(undefined);
  }

  async remove(userId: string): Promise<void> {
    if (this.session?.meta.user_id === userId) this.closeSession();
    await this.store.remove(userId);
  }

  dispose(): void {
    this.closeSession();
    this.store.close();
  }

  private closeSession(): void {
    this.session?.dispose();
    this.session = undefined;
  }

  private async requireBundle(userId: string): Promise<AccountKeyBundle> {
    const stored = await this.store.get(userId);
    if (!stored) throw new Error(`Akun "${userId}" tidak ditemukan di perangkat ini.`);
    return stored;
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}
