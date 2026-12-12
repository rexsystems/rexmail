import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { "@": path.resolve(import.meta.dirname, "src") },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    // The pages are served from inside the binary; keep them lean.
    chunkSizeWarningLimit: 700,
  },
  server: {
    proxy: { "/api": { target: "https://127.0.0.1:8443", secure: false } },
  },
});
