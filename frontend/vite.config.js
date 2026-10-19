import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Dev server proxies the API to the FastAPI backend so the UI can run on a
// separate port with hot reload. The production build is served by the
// backend itself from frontend/dist, where /api is same-origin.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8077", changeOrigin: true },
    },
  },
  build: { outDir: "dist", emptyOutDir: true },
});
