import { defineConfig } from "vite";
import { resolve } from "node:path";

export default defineConfig({
  base: "./",
  root: resolve("extension"),
  publicDir: resolve("extension/public"),
  css: {
    postcss: {
      plugins: [],
    },
  },
  build: {
    outDir: resolve("extension/dist"),
    emptyOutDir: true,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      input: {
        sidepanel: resolve("extension/sidepanel.html"),
      },
    },
  },
});
