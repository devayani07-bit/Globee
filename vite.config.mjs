import { defineConfig } from 'vite';
export default defineConfig({
  define: { 'process.env.NODE_ENV': JSON.stringify('production') },
  build: {
    lib: { entry: 'insights.jsx', name: 'ShieldCharts', formats: ['iife'], fileName: () => 'insights.js' },
    rollupOptions: {
      onwarn(warn, defaultHandler) {
        if (warn.code !== 'MODULE_LEVEL_DIRECTIVE') defaultHandler(warn);
      },
    },
  },
});
