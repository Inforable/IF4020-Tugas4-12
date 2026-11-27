import type { Server } from 'node:http';
import { openDb } from './db.js';
import { createHttpServer } from './http.js';
import { registerAccount } from './routes/account.js';
import { registerMeta } from './routes/meta.js';
import { registerSimd } from './routes/simd.js';
import { registerTopup } from './routes/topup.js';
import { registerTransact } from './routes/transact.js';

export interface App {
  server: Server;
  close(): Promise<void>;
}

export function createApp(opts: { dbPath: string }): App {
  const db = openDb(opts.dbPath);
  const server = createHttpServer((route) => {
    registerMeta(route);
    registerAccount(route, db);
    registerTopup(route, db);
    registerTransact(route, db);
    registerSimd(route, db);
  });
  return {
    server,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => {
          db.close();
          resolve();
        });
      }),
  };
}
