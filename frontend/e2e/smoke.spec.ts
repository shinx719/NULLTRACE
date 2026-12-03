import { expect, test } from "@playwright/test";
import { createAudit, createTarget, expectCleanText } from "./helpers";

// Основная конфигурация Compose: исполнитель не подключён (503 EXECUTOR_UNAVAILABLE).
test("@smoke UI against the real backend without an executor", async ({ page }) => {
  const name = `E2E smoke ${Date.now()}`;
  await page.goto("/");
  await expect(page.getByTestId("backend-status").first()).toHaveAttribute("data-state", "ok");
  await expect(page.getByRole("heading", { name: "Обзор" })).toBeVisible();

  await createTarget(page, name);
  await createAudit(page, name, "BLACK_BOX");

  // Запуск отклоняется backend: понятное сообщение и код, аудит остаётся в очереди.
  await page.getByRole("button", { name: "Запустить" }).click();
  const error = page.getByTestId("api-error");
  await expect(error).toHaveAttribute("data-error-code", "EXECUTOR_UNAVAILABLE");
  await expect(error).toContainText("Исполнитель аудита или движок анализа недоступен");
  await expect(error).toContainText("EXECUTOR_UNAVAILABLE · HTTP 503");
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "QUEUED");

  // Отмена QUEUED → CANCELLED (200); после перезагрузки состояние сохраняется.
  await page.getByRole("button", { name: "Отменить" }).click();
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "CANCELLED");
  await page.reload();
  await expect(page.getByTestId("audit-status")).toHaveAttribute("data-status", "CANCELLED");
  await expect(page.getByText("Результаты доступны только для завершённого аудита.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Запустить" })).toHaveCount(0);

  // Неизвестный маршрут SPA и неизвестный аудит.
  await page.goto("/audits/00000000-0000-4000-8000-000000000000");
  await expect(page.getByTestId("api-error")).toHaveAttribute("data-error-code", "NOT_FOUND");
  await expectCleanText(page);
});
