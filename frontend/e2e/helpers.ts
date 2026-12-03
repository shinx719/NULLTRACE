import { expect, type Page } from "@playwright/test";

export const AUDIT_URL = /\/audits\/([0-9a-f-]{36})$/;
export const COMPARISON_URL = /\/comparisons\/([0-9a-f-]{36})$/;
const BANNED = /устранено|исправлено|\bFIXED\b|\bRESOLVED\b|\bREMEDIATED\b|NaN|Infinity/;

export async function snap(page: Page, name: string, fullPage = true) {
  const dir = process.env.E2E_SCREENSHOT_DIR;
  if (dir) await page.screenshot({ path: `${dir}/${name}.png`, fullPage });
}

/** REQ-027 и отсутствие нечисловых значений в отображаемом тексте. */
export async function expectCleanText(page: Page) {
  const text = await page.locator("main").innerText();
  expect(text).not.toMatch(BANNED);
}

export async function createTarget(page: Page, name: string) {
  await page
    .getByRole("navigation", { name: "Основная навигация" })
    .getByRole("link", { name: "Цели" })
    .click();
  await page.getByLabel("Название").fill(name);
  await page.getByRole("button", { name: "Создать цель" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Цель создана." })).toBeVisible();
  await expect(
    page.locator(`[data-testid="target-row"][data-target-name="${name}"]`),
  ).toBeVisible();
}

/** Создать аудит через форму; возвращает его идентификатор. */
export async function createAudit(page: Page, target: string, mode: "BLACK_BOX" | "GRAY_BOX") {
  await page
    .getByRole("navigation", { name: "Основная навигация" })
    .getByRole("link", { name: "Аудиты" })
    .click();
  await page.getByLabel("Цель").selectOption({ label: target });
  await page.locator(`input[name="audit-mode"][value="${mode}"]`).check();
  await page.getByRole("button", { name: "Создать аудит" }).click();
  await expect(page).toHaveURL(AUDIT_URL);
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "QUEUED");
  return AUDIT_URL.exec(page.url())?.[1] ?? "";
}

export async function tile(page: Page, testId: string) {
  return page.getByTestId(`${testId}-value`);
}
