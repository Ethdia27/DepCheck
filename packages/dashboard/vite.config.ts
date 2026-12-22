import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: '../server/public',
    emptyOutDir: true,
    // Most licences ask for their text to be shipped with copies.
    license: { fileName: 'licenses.md' },
  },
  server: { proxy: { '/api': process.env.DEPCHECK_SERVER_URL ?? 'http://localhost:3000' } },
});
