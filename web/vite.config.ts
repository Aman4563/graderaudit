import { defineConfig, type Plugin } from "vite";
import vercel from "./vercel.json" with { type: "json" };

// The host sends the headers in vercel.json. The local preview sends the same ones, so that the tests
// run under them. A worker follows the policy on its own script. Submissions run there, so it can't
// connect to anything, not even this site: /core.zip holds the answers. The page passes in what it
// needs.
const headers: Plugin = {
  name: "headers",
  configurePreviewServer(server) {
    server.middlewares.use((request, response, next) => {
      const path = request.url?.replace(/[?#].*/, "") ?? "/";
      for (const { source, headers } of vercel.headers) {
        if (!new RegExp(`^${source}$`).test(path)) continue;
        for (const { key, value } of headers) response.setHeader(key, value);
      }
      next();
    });
  },
};

export default defineConfig({
  appType: "mpa",
  plugins: [headers],
  worker: { format: "es" },
  build: {
    target: "es2022",
    modulePreload: false,
  },
});
