import { defineConfig } from "vite";

export default defineConfig({
  base: "./",
  css: {
    postcss: {
      plugins: [],
    },
  },
  build: {
    outDir: "docs",
    emptyOutDir: true,
    chunkSizeWarningLimit: 900,
  },
});
