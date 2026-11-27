import type { AddressInfo } from 'node:net';
import { createApp } from './app.js';

const host = process.env.HOST || 'localhost';
const parsedPort = Number(process.env.PORT || 3001);
const port = Number.isInteger(parsedPort) && parsedPort >= 0 && parsedPort <= 65535 ? parsedPort : 3001;
const dbPath = process.env.DB_PATH ?? 'server/storage/fhe.db';
const app = createApp({ dbPath });

app.server.listen(port, host, () => {
  const addr = app.server.address() as AddressInfo | null;
  console.log(`FHE server listening on http://${host}:${addr ? addr.port : port}`);
});

const shutdown = () => {
  void app.close().then(() => process.exit(0));
};
process.once('SIGTERM', shutdown);
process.once('SIGINT', shutdown);
