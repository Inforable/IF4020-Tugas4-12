import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const clientRoot = fileURLToPath(new URL('.', import.meta.url));
const repoRoot = fileURLToPath(new URL('..', import.meta.url));

export default defineConfig({
  root: clientRoot,
  envDir: clientRoot,
  server: {
    port: 5173,
    strictPort: true,
    fs: { allow: [repoRoot] },
  },
  preview: { port: 4173 },
  optimizeDeps: { exclude: ['node-seal'] },
  build: { target: 'esnext', outDir: 'dist', emptyOutDir: true },
});
