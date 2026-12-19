import { defineConfig, devices } from "@playwright/test";

/**
 * Browser end-to-end tests. They start the built dashboard in mock mode
 * (no SENTINELX_API_URL), so they need no backend, and click through it like
 * an analyst would. Run `npm run build` first, then `npm run test:e2e`.
 */
const PORT = 3100;

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false, // the tests share one mock store, so run them in order
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "list",
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"], viewport: { width: 1440, height: 900 } } }],
  webServer: {
    // The standalone server is what the Docker image runs.
    command: "node scripts/start-standalone.mjs",
    url: `http://127.0.0.1:${PORT}/`,
    env: { PORT: String(PORT), HOSTNAME: "127.0.0.1", SENTINELX_API_URL: "" },
    reuseExistingServer: !process.env.CI,
    timeout: 60_000,
  },
});
