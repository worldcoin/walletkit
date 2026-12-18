import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "tests",
  timeout: 60_000,
  workers: 1,
  use: { baseURL: "http://127.0.0.1:4173", channel: "chrome" },
  webServer: [
    {
      command: "bun run test:serve",
      url: "http://127.0.0.1:4173",
      reuseExistingServer: false,
    },
    {
      // The same site, served with the COOP and COEP headers of cross-origin isolation.
      command: "bun run test:serve:isolated",
      url: "http://127.0.0.1:4174",
      reuseExistingServer: false,
    },
  ],
});
