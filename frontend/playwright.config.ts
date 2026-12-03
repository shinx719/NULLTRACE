import { defineConfig, devices } from "@playwright/test";

// Браузерные E2E против развёрнутого NULLTRACE (nginx frontend → backend), только 127.0.0.1.
//   @smoke — основная конфигурация Compose без исполнителя (CI job compose);
//   @lab   — полный демонстрационный сценарий в учебной лаборатории (CI job lab-compose).
// Трассировка и видео не сохраняются (в них попали бы тела ответов); скриншоты — только при
// явном E2E_SCREENSHOT_DIR.
const baseURL = process.env.E2E_BASE_URL ?? "http://127.0.0.1:8080";
if (!/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(baseURL)) {
  throw new Error("E2E_BASE_URL: допускается только локальный адрес");
}

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  reporter: [["list"]],
  outputDir: "test-results",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL,
    locale: "ru-RU",
    timezoneId: "UTC",
    viewport: { width: 1920, height: 1080 },
    trace: "off",
    video: "off",
    screenshot: "off",
    serviceWorkers: "block",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { width: 1920, height: 1080 },
        // Локально можно использовать установленный браузер: PW_CHANNEL=msedge | chrome.
        channel: process.env.PW_CHANNEL || undefined,
      },
    },
  ],
});
