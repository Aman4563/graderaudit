import { defineConfig, type Plugin } from "vite";

const PAGE_POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "connect-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

// A worker follows the policy on its own script. Submissions run there, so it can't connect to
// anything, not even this site: /core.zip holds the answers. The page passes in what it needs.
const WORKER_POLICY = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'none'",
  "connect-src 'none'",
].join("; ");

const policies: Plugin = {
  name: "content-security-policy",
  configurePreviewServer(server) {
    server.middlewares.use((request, response, next) => {
      const worker = request.url?.startsWith("/assets/py.worker");
      response.setHeader("Content-Security-Policy", worker ? WORKER_POLICY : PAGE_POLICY);
      next();
    });
  },
};

export default defineConfig({
  appType: "mpa",
  plugins: [policies],
  worker: { format: "es" },
  build: {
    target: "es2022",
    modulePreload: false,
    rolldownOptions: { input: "spike.html" },
  },
});
