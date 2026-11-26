import { createApp } from './app.js';

const port = Number(process.env.PORT ?? 3001);
const dbPath = process.env.DB_PATH ?? 'server/storage/fhe.db';
const app = createApp({ dbPath });
app.server.listen(port, () => console.log(`FHE server listening on :${port}`));
