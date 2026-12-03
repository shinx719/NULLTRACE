import { expect, test, type Page } from "@playwright/test";
import { COMPARISON_URL, createAudit, createTarget, expectCleanText, snap } from "./helpers";

// Полный демонстрационный сценарий через UI в учебной лаборатории (NULLTRACE_EXECUTOR=lab).
// Ожидаемые числа — результаты текущего зарегистрированного сценария training-lab-v1/scenario-1
// (T-017), а не константы frontend: UI показывает данные backend, тест сверяет их с ожиданием.
const AUDIT_TIMEOUT = 240_000;

async function runAudit(page: Page, target: string, mode: "BLACK_BOX" | "GRAY_BOX") {
  const id = await createAudit(page, target, mode);
  await page.getByRole("button", { name: "Запустить" }).click();
  // Без sleep: ожидание конкретного состояния интерфейса (опрос статуса выполняет UI).
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "COMPLETED", {
    timeout: AUDIT_TIMEOUT,
  });
  await expect(page.getByTestId("audit-summary")).toBeVisible();
  return id;
}

async function expectSummary(
  page: Page,
  obs: string,
  endpoints: string,
  success: string,
  findings: string,
) {
  await expect(page.getByTestId("sum-observations-value")).toHaveText(obs);
  await expect(page.getByTestId("sum-endpoints-value")).toHaveText(endpoints);
  await expect(page.getByTestId("sum-success-value")).toHaveText(success);
  await expect(page.getByTestId("sum-findings-value")).toHaveText(findings);
}

test("@lab full demo scenario: Black Box, Gray Box, comparison", async ({ page }) => {
  test.setTimeout(12 * 60_000);
  const target = `E2E lab ${Date.now()}`;

  // 1–2. Открыть NULLTRACE, создать учебную цель.
  await page.goto("/");
  await expect(page.getByTestId("backend-status").first()).toHaveAttribute("data-state", "ok");
  await createTarget(page, target);
  await snap(page, "01-targets");

  // 3–5. BLACK_BOX: создать, запустить, дождаться COMPLETED, открыть результаты.
  const black = await runAudit(page, target, "BLACK_BOX");
  await expectSummary(page, "8", "8", "4", "17");
  await expect(page.getByTestId("finding-item")).toHaveCount(17);
  await expect(page.getByTestId("pagination")).toHaveCount(0);
  await snap(page, "02-black-box-results");

  // 6–7. GRAY_BOX.
  const gray = await runAudit(page, target, "GRAY_BOX");
  await expectSummary(page, "12", "11", "9", "28");
  // Пагинация находок аудита через API (25 на страницу).
  await expect(page.getByTestId("pagination-range")).toHaveText("1–25 из 28");
  await page.getByRole("button", { name: "Вперёд" }).click();
  await expect(page.getByTestId("pagination-range")).toHaveText("26–28 из 28");
  await expect(page.getByTestId("finding-item")).toHaveCount(3);
  // Фильтр по severity.
  await page.getByRole("button", { name: "Low", exact: true }).first().click();
  await expect(page.getByTestId("finding-item")).toHaveCount(9);
  await expect(page.locator('[data-testid="finding-item"] [data-severity="LOW"]')).toHaveCount(9);
  await page.getByRole("tab", { name: /Endpoints/ }).click();
  await expect(page.getByTestId("endpoint-row")).toHaveCount(11);
  await page.getByRole("tab", { name: /Находки/ }).click();
  await snap(page, "03-gray-box-results");

  // 8. Сравнение BLACK_BOX → GRAY_BOX (кнопка «Сравнить» на странице GRAY_BOX).
  await page.getByRole("link", { name: "Сравнить" }).click();
  await page.getByLabel("Baseline").selectOption(black);
  await page.getByRole("button", { name: "Сравнить", exact: true }).click();
  await expect(page).toHaveURL(COMPARISON_URL);
  const comparisonId = COMPARISON_URL.exec(page.url())?.[1] ?? "";

  // 9. Показатели, графики, предупреждение REQ-027.
  const checkMetrics = async () => {
    await expect(page.getByTestId("req027-notice")).toHaveAttribute(
      "data-notice-code",
      "ABSENCE_IS_NOT_REMEDIATION",
    );
    await expect(page.getByTestId("m-endpoints-value")).toHaveText("8 → 11");
    await expect(page.getByTestId("m-success-value")).toHaveText("4 → 9");
    await expect(page.getByTestId("m-observations-value")).toHaveText("8 → 12");
    await expect(page.getByTestId("m-findings-common-value")).toHaveText("17");
    await expect(page.getByTestId("m-findings-candidate-only-value")).toHaveText("11");
    await expect(page.getByTestId("m-findings-baseline-only-value")).toHaveText("0");
    await expect(page.getByTestId("m-common-changed-value")).toHaveText("4");
    await expect(page.getByTestId("set-endpoints-jaccard")).toHaveText("0,727273");
    await expect(page.getByTestId("set-findings-jaccard")).toHaveText("0,607143");
    const endpoints = page.getByTestId("set-endpoints");
    await expect(endpoints.getByTestId("overlap-common")).toHaveText("8");
    await expect(endpoints.getByTestId("overlap-candidate-only")).toHaveText("3");
    await expect(page.getByTestId("compare-bars")).toBeVisible();
    await expect(page.getByTestId("severity-compare")).toBeVisible();
  };
  await checkMetrics();
  await expectCleanText(page);
  // UI показывает значения API без пересчёта.
  const api = await (await page.request.get(`/api/v1/comparisons/${comparisonId}`)).json();
  expect(api.findings.findings.jaccard_similarity).toBe(0.607143);
  expect(api.endpoints.unique.jaccard_similarity).toBe(0.727273);
  await snap(page, "04-comparison");

  // 10. Детальный анализ: фильтры и пагинация.
  const details = page.getByTestId("comparison-details");
  await expect(details.getByTestId("pagination-range")).toHaveText("1–25 из 28");
  await details.getByRole("button", { name: "Вперёд" }).click();
  await expect(details.getByTestId("pagination-range")).toHaveText("26–28 из 28");
  await details.getByRole("radio", { name: "Изменившиеся общие" }).click();
  await expect(page.getByTestId("cmp-finding-item")).toHaveCount(4);
  await expect(page.locator('[data-testid="cmp-finding-item"][data-group="COMMON"]')).toHaveCount(
    4,
  );
  await page.getByTestId("cmp-finding-item").first().locator("summary").click();
  await expect(page.getByTestId("appeared-variants").first()).toContainText("200");
  await snap(page, "05-comparison-changed");
  await details.getByRole("radio", { name: "Только candidate" }).click();
  await expect(page.getByTestId("cmp-finding-item")).toHaveCount(11);
  await details.getByRole("radio", { name: "Только baseline" }).click();
  await expect(page.getByText("Нет элементов, соответствующих фильтру.")).toBeVisible();
  await details.getByRole("tab", { name: "Endpoints" }).click();
  await details.getByRole("radio", { name: "Только candidate" }).click();
  await expect(page.getByTestId("cmp-endpoint-row")).toHaveCount(3);
  await details.getByRole("radio", { name: "Изменившиеся общие" }).click();
  await expect(page.getByTestId("cmp-endpoint-row")).toHaveCount(4);
  await snap(page, "06-comparison-endpoints");

  // 11. Перезагрузка: результаты и фильтры сохранены (данные из backend, состояние — в URL).
  await page.reload();
  await checkMetrics();
  await expect(page.getByTestId("cmp-endpoint-row")).toHaveCount(4);

  // Повторное создание той же пары открывает существующее сравнение (HTTP 200).
  await page
    .getByRole("navigation", { name: "Основная навигация" })
    .getByRole("link", { name: "Сравнения" })
    .click();
  await page.getByLabel("Цель").selectOption({ label: target });
  await page.getByLabel("Baseline").selectOption(black);
  await page.getByLabel("Candidate").selectOption(gray);
  await page.getByRole("button", { name: "Сравнить", exact: true }).click();
  await expect(page.getByTestId("comparison-existing")).toBeVisible();
  await expect(page).toHaveURL(new RegExp(`/comparisons/${comparisonId}$`));

  await page
    .getByRole("navigation", { name: "Основная навигация" })
    .getByRole("link", { name: "Обзор" })
    .click();
  await expect(page.getByTestId("overview-latest-comparison")).toContainText("0,607143");
  await snap(page, "07-overview");
});
