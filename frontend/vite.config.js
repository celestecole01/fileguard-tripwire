import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the dashboard (http://localhost:5173) proxies /api to the backend (http://localhost:8000),
// so the browser only talks to one origin.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: process.env.VITE_PROXY_TARGET || "http://localhost:8000", changeOrigin: true },
    },
  },
});
