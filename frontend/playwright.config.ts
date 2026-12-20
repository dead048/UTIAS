import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "tests",
  workers: 1,
  timeout: 180000,
  expect: { timeout: 35000 },
  use: {
    actionTimeout: 35000,
    baseURL: process.env.BASE_URL || "http://127.0.0.1:3000",
    headless: true,
    launchOptions: process.env.CHROMIUM
      ? { executablePath: process.env.CHROMIUM }
      : undefined,
    screenshot: "only-on-failure",
  },
});
