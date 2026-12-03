import { readFile } from "node:fs/promises";
import { expect, test, type Page, type TestInfo } from "@playwright/test";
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

  // 12. Отчёты (T-019): открыть HTML, скачать отчёты по каждому аудиту и по сравнению.
  await checkReports(page, test.info(), { black, gray, comparisonId });
});

type Ids = { black: string; gray: string; comparisonId: string };

/** Скачать отчёт кнопкой раздела «Отчёты»; возвращает содержимое файла. */
async function download(page: Page, info: TestInfo, panel: string, format: string, name: string) {
  const [file] = await Promise.all([
    page.waitForEvent("download"),
    page.getByTestId(panel).getByTestId(`report-download-${format}`).click(),
  ]);
  expect(file.suggestedFilename()).toBe(name);
  const path = info.outputPath(name);
  await file.saveAs(path);
  return readFile(path);
}

async function checkReports(page: Page, info: TestInfo, { black, gray, comparisonId }: Ids) {
  await page
    .getByRole("navigation", { name: "Основная навигация" })
    .getByRole("link", { name: "Отчёты" })
    .click();
  await expect(page.getByRole("heading", { name: "Отчёты" })).toBeVisible();

  // Отчёты по аудитам: метрики JSON — фактические данные сценария (не константы отчётности).
  const expected = {
    [black]: { obs: 8, endpoints: 8, success: 4, findings: 17, mode: "BLACK_BOX" },
    [gray]: { obs: 12, endpoints: 11, success: 9, findings: 28, mode: "GRAY_BOX" },
  };
  for (const [id, e] of Object.entries(expected)) {
    await page.getByLabel("Выберите завершённый аудит").selectOption(id);
    const json = JSON.parse(
      (
        await download(page, info, "reports-audit", "json", `nulltrace-audit-report-${id}.json`)
      ).toString("utf-8"),
    );
    expect(json.schema_version).toBe("nulltrace-report/1");
    expect(json.report_type).toBe("audit");
    expect(json.audit.mode).toBe(e.mode);
    expect(json.summary.http_observations).toBe(e.obs);
    expect(json.summary.unique_endpoints).toBe(e.endpoints);
    expect(json.summary.endpoints_success).toBe(e.success);
    expect(json.summary.findings).toBe(e.findings);
    expect(json.findings).toHaveLength(e.findings); // полный результат, не страница UI
    expect(json.recommendations.length).toBeGreaterThan(0);
    const pdf = await download(
      page,
      info,
      "reports-audit",
      "pdf",
      `nulltrace-audit-report-${id}.pdf`,
    );
    expect(pdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");
    const html = (
      await download(page, info, "reports-audit", "html", `nulltrace-audit-report-${id}.html`)
    ).toString("utf-8");
    expect(html).toContain(id);
    expect(html).toContain("PASSIVE_ANALYSIS_SCOPE");
    expect(html).not.toMatch(/<script|\ssrc=|\shref=/i);
  }
  await snap(page, "08-reports");

  // Открыть HTML-отчёт по GRAY_BOX в новой вкладке: CSP backend (одна политика), стиль применён.
  const [popup] = await Promise.all([
    page.waitForEvent("popup"),
    page.getByTestId("reports-audit").getByTestId("report-open-html").click(),
  ]);
  const errors: string[] = [];
  popup.on("console", (m) => {
    if (m.type() === "error") errors.push(m.text());
  });
  await popup.waitForLoadState();
  await expect(popup.getByRole("heading", { name: "Отчёт по аудиту" })).toBeVisible();
  await expect(popup.locator(".brand-name")).toHaveCSS("color", "rgb(14, 116, 144)");
  await snap(popup, "09-report-html", false); // документ длинный: только первый экран
  await popup.close();
  expect(errors).toEqual([]);
  const head = await page.request.get(`/api/v1/audits/${gray}/report?format=html`);
  const csp = head.headersArray().filter((h) => h.name.toLowerCase() === "content-security-policy");
  expect(csp).toHaveLength(1); // общая CSP приложения не добавляется к документу отчёта
  expect(csp[0]?.value).toMatch(/^default-src 'none'; style-src 'sha256-/);
  expect(head.headers()["cache-control"]).toBe("no-store");
  expect(head.headers()["content-disposition"]).toBe(
    `inline; filename="nulltrace-audit-report-${gray}.html"`,
  );

  // Отчёт по сравнению: метрики T-017 и обязательное предупреждение.
  await page.getByLabel("Выберите сравнение").selectOption(comparisonId);
  const cmp = JSON.parse(
    (
      await download(
        page,
        info,
        "reports-comparison",
        "json",
        `nulltrace-comparison-report-${comparisonId}.json`,
      )
    ).toString("utf-8"),
  );
  expect(cmp.report_type).toBe("comparison");
  expect(cmp.notices[0].code).toBe("ABSENCE_IS_NOT_REMEDIATION");
  expect(cmp.endpoint_metrics.unique.jaccard_similarity).toBe(0.727273);
  expect(cmp.finding_metrics.findings.jaccard_similarity).toBe(0.607143);
  expect(cmp.finding_metrics.findings.common_count).toBe(17);
  expect(cmp.finding_metrics.findings.candidate_only_count).toBe(11);
  expect(cmp.finding_metrics.common_changed).toBe(4);
  expect(cmp.findings).toHaveLength(28);
  const cmpHtml = (
    await download(
      page,
      info,
      "reports-comparison",
      "html",
      `nulltrace-comparison-report-${comparisonId}.html`,
    )
  ).toString("utf-8");
  expect(cmpHtml).toContain("ABSENCE_IS_NOT_REMEDIATION");
  expect(cmpHtml).toContain("0.607143");
  const cmpPdf = await download(
    page,
    info,
    "reports-comparison",
    "pdf",
    `nulltrace-comparison-report-${comparisonId}.pdf`,
  );
  expect(cmpPdf.subarray(0, 5).toString("latin1")).toBe("%PDF-");
  await expectCleanText(page);

  // Скачанный HTML открывается автономно: без backend и интернета, без сетевых запросов.
  const browser = page.context().browser();
  if (browser === null) throw new Error("browser context expected");
  const offline = await browser.newContext({ offline: true });
  const requests: string[] = [];
  offline.on("request", (r) => requests.push(r.url()));
  const view = await offline.newPage();
  const path = info.outputPath(`nulltrace-comparison-report-${comparisonId}.html`);
  await view.goto(`file://${path.replace(/\\/g, "/").replace(/^([A-Za-z]):/, "/$1:")}`);
  await expect(
    view.getByRole("heading", { name: "Отчёт по дифференциальному сравнению" }),
  ).toBeVisible();
  await expect(view.locator(".brand-name")).toHaveCSS("color", "rgb(14, 116, 144)");
  expect(requests.filter((u) => !u.startsWith("file:"))).toEqual([]);
  await offline.close();
}
