import { readFile } from "node:fs/promises";
import { expect, test, type Page } from "@playwright/test";
import { COMPARISON_URL, createAudit, expectCleanText, snap } from "./helpers";

// Веб-аудит собственного стенда целиком через интерфейс (T-031). Запускает web/scripts/web-ui-check.sh:
// он поднимает область и стек, а билеты и печать оператора выпускает в фоне и пишет в журнал.
const STAND = process.env.E2E_STAND ?? "catalog";
const AUDIT_TIMEOUT = 180_000;

/** Билет выпущен: действие в интерфейсе — только после строки журнала оператора. */
async function operatorDid(action: string, id: string) {
  await expect(async () => {
    const log = await readFile(process.env.E2E_OPERATOR_LOG ?? "", "utf8");
    expect(log).toContain(`${action} ${id}`);
  }).toPass({ timeout: 60_000 });
}

async function approveDraft(page: Page) {
  const id = await page.getByTestId("revision").first().getAttribute("data-revision-id");
  await operatorDid("admit", id ?? "");
  await page.getByRole("button", { name: "Утвердить" }).click();
  await expect(page.getByTestId("revision").first()).toHaveAttribute("data-status", "APPROVED");
}

async function runAudit(page: Page, target: string, mode: "BLACK_BOX" | "GRAY_BOX") {
  const id = await createAudit(page, target, mode);
  await operatorDid("execute", id);
  await page.getByRole("button", { name: "Запустить" }).click();
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "COMPLETED", {
    timeout: AUDIT_TIMEOUT,
  });
  await expect(page.getByTestId("audit-summary")).toBeVisible();
  return id;
}

test("@web scope, Black Box, Gray Box, comparison, reports, revocation", async ({ page }) => {
  test.setTimeout(12 * 60_000);
  const target = process.env.E2E_TARGET ?? `E2E ${STAND}`;

  // Цель: стенд и маршруты — только из манифеста, декларация обязательна.
  await page.goto("/targets");
  await page.getByLabel("Тип цели").selectOption("web");
  await page.getByLabel("Стенд", { exact: true }).selectOption(STAND);
  await page.getByLabel("Название").fill(target);
  await page.getByRole("button", { name: "Выбрать все" }).click();
  await expect(page.getByRole("button", { name: "Создать цель" })).toBeDisabled();
  await page.getByLabel(/собственный тестовый стенд/).check();
  await snap(page, "01-web-target");
  await page.getByRole("button", { name: "Создать цель" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Цель создана." })).toBeVisible();

  // Область: DRAFT → APPROVED.
  await page
    .locator(`[data-testid="target-row"][data-target-name="${target}"]`)
    .getByRole("link", { name: "Область" })
    .click();
  await expect(page.getByTestId("revision")).toHaveAttribute("data-status", "DRAFT");
  await approveDraft(page);
  await snap(page, "02-scope-approved");
  const scopeUrl = page.url();

  const black = await runAudit(page, target, "BLACK_BOX");
  await expect(page.getByTestId("audit-session")).toHaveCount(0);
  await expect(page.getByRole("tab", { name: /Аутентификация/ })).toHaveCount(0);
  await snap(page, "03-black-box");
  const observations = await page.getByTestId("sum-observations-value").innerText();

  const gray = await runAudit(page, target, "GRAY_BOX");
  await expect(page.getByTestId("audit-session")).toHaveAttribute("data-state", "TERMINATED");
  // Служебные запросы в показатели маршрутов не входят: наблюдений столько же, сколько в BLACK_BOX.
  await expect(page.getByTestId("sum-observations-value")).toHaveText(observations);
  await snap(page, "04-gray-box");
  await page.getByRole("tab", { name: /Аутентификация/ }).click();
  await expect(page.getByTestId("audit-service").getByTestId("endpoint-row").first()).toBeVisible();
  await snap(page, "05-gray-box-service");

  // Сравнение BLACK_BOX → GRAY_BOX.
  const compare = async (baseline: string, candidate: string) => {
    await page.goto("/comparisons");
    await page.getByLabel("Цель").selectOption({ label: target });
    await page.getByLabel("Baseline").selectOption(baseline);
    await page.getByLabel("Candidate").selectOption(candidate);
    await page.getByRole("button", { name: "Сравнить" }).click();
  };
  await compare(black, gray);
  await expect(page).toHaveURL(COMPARISON_URL);
  await expect(page.getByTestId("req027-notice")).toBeVisible();
  await expect(page.getByTestId("comparison-notice")).toContainText("ACCESS_LEVEL_DIFFERENCE");
  await expect(page.getByText("nulltrace-diff/2")).toBeVisible();
  await expectCleanText(page);
  await snap(page, "06-comparison");
  await page.getByRole("tab", { name: "Аутентификация" }).click();
  await expect(
    page.getByTestId("cmp-service").getByTestId("cmp-endpoint-row").first(),
  ).toBeVisible();
  const comparisonUrl = page.url().split("?")[0] ?? "";

  // Отчёты из интерфейса.
  for (const format of ["JSON", "PDF"]) {
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: `Скачать ${format}` }).click();
    expect((await download).suggestedFilename()).toMatch(/^nulltrace-comparison-report-/);
  }

  // Отзыв: пометка в сравнении, новая ревизия с другим покрытием, отказ несовместимой пары.
  await page.goto(scopeUrl);
  await page.getByRole("button", { name: "Отозвать" }).click();
  await page.getByRole("button", { name: "Отозвать область" }).click();
  await expect(page.getByTestId("revision")).toHaveAttribute("data-status", "REVOKED");
  await page.goto(comparisonUrl);
  await expect(page.getByText("SCOPE_REVOKED_AFTER_AUDIT")).toBeVisible();

  await page.goto(scopeUrl);
  const form = page.getByTestId("create-revision");
  await form.getByRole("checkbox").first().check();
  await form.getByLabel(/собственный тестовый стенд/).check();
  await form.getByRole("button", { name: "Создать ревизию" }).click();
  await expect(page.getByTestId("revision")).toHaveCount(2);
  await approveDraft(page);
  await snap(page, "07-scope-history");
  const narrow = await runAudit(page, target, "BLACK_BOX");
  await compare(black, narrow);
  const error = page.getByTestId("api-error");
  await expect(error).toHaveAttribute("data-error-code", "AUDITS_INCOMPATIBLE");
  await expect(error).toContainText("COVERAGE_MISMATCH");
  await snap(page, "08-incompatible");
});
