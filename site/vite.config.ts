import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  base: '/pe-hardening-audit/',
  plugins: [react()],
  // README.md and SECURITY.md are imported from the repository root so the site cannot drift from them.
  server: { port: 5187, strictPort: true, fs: { allow: ['..'] } },
  preview: { port: 5188, strictPort: true },
});
