import { existsSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, type Plugin } from "vite";
import vercel from "./vercel.json" with { type: "json" };

// The host sends the headers in vercel.json. The local preview sends the same ones, so that the tests
// run under them. A worker follows the policy on its own script. Submissions run there, so it can't
// connect to anything, not even this site: /core.zip holds the answers. The page passes in what it
// needs. Routes after "hit" are only for files that exist, or browsers would remember a 404 for a year.
const headers: Plugin = {
  name: "headers",
  configurePreviewServer(server) {
    server.middlewares.use((request, response, next) => {
      const path = request.url?.replace(/[?#].*/, "") ?? "/";
      for (const { src, headers, handle } of vercel.routes) {
        if (handle === "hit" && !existsSync(join(server.config.root, "dist", path))) break;
        if (!src || !new RegExp(`^${src}$`).test(path)) continue;
        for (const [name, value] of Object.entries(headers)) response.setHeader(name, value);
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
