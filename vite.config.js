import { defineConfig } from 'vite';
export default defineConfig({
  base: './',
  build: {
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 20000,
    rollupOptions: {
      output: {
        // Deterministic name for the shielded runtime chunk so the
        // gateway can re-import it under ?gen=N for a fresh WASM
        // instance on tunnel rebuild (setupMixTunnel is once-only
        // per module instance). Everything else stays hashed.
        chunkFileNames: (chunk) => (chunk.name === 'mix-runtime'
          ? 'assets/mix-runtime.js'
          : 'assets/[name]-[hash].js'),
      },
    },
  },
});
