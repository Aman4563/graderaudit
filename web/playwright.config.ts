import { defineConfig, devices } from "@playwright/test";

const PORT = 4319;
/** Set this to test a deployed copy, instead of starting a server here. */
const SITE = process.env["SITE_URL"];

export default defineConfig({
  testDir: "tests",
  timeout: 90_000,
  workers: 2,
  forbidOnly: !!process.env.CI,
  reporter: "list",
  use: { baseURL: SITE || `http://localhost:${PORT}` },
  projects: [
    { name: "chromium", use: devices["Desktop Chrome"] },
    { name: "firefox", use: devices["Desktop Firefox"] },
    { name: "webkit", use: devices["Desktop Safari"] },
  ],
  webServer: SITE
    ? undefined
    : {
        command: `npm run preview -- --port ${PORT} --strictPort`,
        port: PORT,
        reuseExistingServer: false,
      },
});
