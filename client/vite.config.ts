import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const clientRoot = fileURLToPath(new URL('.', import.meta.url));
const repoRoot = fileURLToPath(new URL('..', import.meta.url));

export default defineConfig({
  root: clientRoot,
  // `.env` / `.env.local` dibaca dari folder client/
  envDir: clientRoot,
  server: {
    port: 5173,
    strictPort: true,
    // Izinkan import berkas bersama di luar client/ (config/ckks-profiles.json)
    fs: { allow: [repoRoot] },
  },
  preview: { port: 4173 },
  // node-seal memuat seal_throws.wasm lewat `new URL(..., import.meta.url)`.
  // Pre-bundling dependency memindahkan JS-nya sehingga path .wasm rusak, jadi dikecualikan.
  optimizeDeps: { exclude: ['node-seal'] },
  // seal_throws.js memakai top-level await
  build: { target: 'esnext', outDir: 'dist', emptyOutDir: true },
});
