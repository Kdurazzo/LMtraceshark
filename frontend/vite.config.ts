import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const backendPort = process.env.TRACESHARK_PORT || "9740";
const backendTarget = `http://127.0.0.1:${backendPort}`;

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: backendTarget,
        changeOrigin: true,
        ws: true,
      },
      "/otlp": {
        target: backendTarget,
        changeOrigin: true,
      },
      "/healthz": backendTarget,
    },
  },
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: false,
  },
});
