import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { COMPARISON, NOTICE, TARGET, audit, page } from "../test/fixtures";
import { apiError, deferred, file, json, mockApi, networkError } from "../test/mockApi";
import { renderAt } from "../test/render";

const health = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.1.0" }),
};
const DONE = audit({
  id: "aaaaaaaa-0000-4000-8000-000000000009",
  status: "COMPLETED",
  started_at: "2026-12-03T10:02:00Z",
  finished_at: "2026-12-03T10:03:00Z",
});
const QUEUED = audit({ id: "aaaaaaaa-0000-4000-8000-000000000008" });
const REPORT = `/v1/audits/${DONE.id}/report`;
const lists = {
  ...health,
  "GET /v1/targets": json(200, page([TARGET], 1, 200)),
  "GET /v1/audits": json(200, page([QUEUED, DONE], 2, 200)),
  "GET /v1/comparisons": json(200, page([COMPARISON], 1, 200)),
};

let clicked: { href: string; download: string }[];
beforeEach(() => {
  clicked = [];
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
    this: HTMLAnchorElement,
  ) {
    clicked.push({ href: this.href, download: this.download });
  });
  URL.createObjectURL = vi.fn(() => "blob:report");
  URL.revokeObjectURL = vi.fn();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function chooseAudit() {
  renderAt("/reports");
  const select = await screen.findByLabelText("Выберите завершённый аудит");
  await userEvent.selectOptions(select, DONE.id);
  return within(screen.getByTestId("reports-audit"));
}

describe("reports section", () => {
  it("is reachable from the navigation and offers only completed audits", async () => {
    mockApi(lists);
    renderAt("/");
    const link = await screen.findByRole("link", { name: "Отчёты" });
    expect(link).toHaveAttribute("href", "/reports");
    await userEvent.click(link);
    const select = await screen.findByLabelText("Выберите завершённый аудит");
    const values = within(select)
      .getAllByRole("option")
      .map((o) => (o as HTMLOptionElement).value);
    expect(values).toEqual(["", DONE.id]); // QUEUED не предлагается
    expect(screen.getByText(/полный результат выбранного аудита или сравнения/)).toBeVisible();
  });

  it("opens HTML in a new tab and downloads PDF without retries", async () => {
    const api = mockApi({
      ...lists,
      [`GET ${REPORT}`]: file("%PDF-1.7 synthetic", "application/pdf"),
    });
    const panel = await chooseAudit();
    const open = panel.getByTestId("report-open-html");
    expect(open).toHaveAttribute("href", `/api${REPORT}?format=html`);
    expect(open).toHaveAttribute("target", "_blank");
    expect(open).toHaveAttribute("rel", "noopener noreferrer");

    await userEvent.click(panel.getByTestId("report-download-pdf"));
    expect(await panel.findByTestId("report-ready")).toHaveTextContent(
      `nulltrace-audit-report-${DONE.id}.pdf`,
    );
    expect(clicked).toEqual([
      { href: "blob:report", download: `nulltrace-audit-report-${DONE.id}.pdf` },
    ]);
    const call = api.calls.find((c) => c.path === REPORT);
    expect(call?.query.get("format")).toBe("pdf");
    expect(call?.query.get("download")).toBe("true");
    expect(api.count("GET", REPORT)).toBe(1);
    await waitFor(() => expect(URL.revokeObjectURL).toHaveBeenCalledWith("blob:report"));
  });

  it("shows a clear error for an oversized report instead of saving an error body", async () => {
    const api = mockApi({ ...lists, [`GET ${REPORT}`]: apiError(422, "REPORT_TOO_LARGE") });
    const panel = await chooseAudit();
    await userEvent.click(panel.getByTestId("report-download-pdf"));
    const error = await panel.findByTestId("api-error");
    expect(error).toHaveAttribute("data-error-code", "REPORT_TOO_LARGE");
    expect(error).toHaveTextContent("превышает допустимый размер");
    expect(clicked).toEqual([]);
    expect(api.count("GET", REPORT)).toBe(1);
  });

  it("does not retry after a network error and keeps buttons usable", async () => {
    const api = mockApi({ ...lists, [`GET ${REPORT}`]: () => networkError() });
    const panel = await chooseAudit();
    await userEvent.click(panel.getByTestId("report-download-json"));
    expect(await panel.findByTestId("api-error")).toHaveTextContent("Backend недоступен");
    expect(api.count("GET", REPORT)).toBe(1);
    expect(clicked).toEqual([]);
    expect(panel.getByTestId("report-download-json")).toBeEnabled();
  });

  it("disables downloads while a report is being prepared", async () => {
    const d = deferred();
    mockApi({ ...lists, [`GET ${REPORT}`]: d.promise });
    const panel = await chooseAudit();
    await userEvent.click(panel.getByTestId("report-download-html"));
    expect(panel.getByTestId("report-download-html")).toHaveTextContent("Формируется…");
    for (const f of ["html", "pdf", "json"]) {
      expect(panel.getByTestId(`report-download-${f}`)).toBeDisabled();
    }
    d.resolve({ status: 200, body: "<!DOCTYPE html>" });
    await panel.findByTestId("report-ready");
  });

  it("does not save a file after the user left the page (stale result)", async () => {
    const d = deferred();
    mockApi({ ...lists, "GET /v1/lab-profiles": json(200, []), [`GET ${REPORT}`]: d.promise });
    const { router } = renderAt("/reports");
    await userEvent.selectOptions(
      await screen.findByLabelText("Выберите завершённый аудит"),
      DONE.id,
    );
    await userEvent.click(screen.getByTestId("report-download-pdf"));
    await userEvent.click(screen.getByRole("link", { name: "Цели" }));
    await screen.findByRole("heading", { name: "Цели" });
    d.resolve({ status: 200, body: "x" });
    await new Promise((r) => setTimeout(r, 20));
    expect(clicked).toEqual([]);
    expect(router.state.location.pathname).toBe("/targets");
  });

  it("comparison report keeps the REQ-027 reminder next to the export actions", async () => {
    mockApi(lists);
    renderAt(`/reports?comparison=${COMPARISON.id}`);
    const panel = within(await screen.findByTestId("reports-comparison"));
    expect(await panel.findByTestId("report-actions")).toHaveAttribute("data-kind", "comparison");
    expect(panel.getByText(/не означает её устранения/)).toBeVisible();
    expect(panel.getByTestId("report-open-html")).toHaveAttribute(
      "href",
      `/api/v1/comparisons/${COMPARISON.id}/report?format=html`,
    );
  });
});

describe("export actions on detail pages", () => {
  it("audit page offers reports only for a completed audit", async () => {
    mockApi({
      ...health,
      [`GET /v1/audits/${QUEUED.id}`]: json(200, QUEUED),
      [`GET /v1/targets/${TARGET.id}`]: json(200, TARGET),
    });
    renderAt(`/audits/${QUEUED.id}`);
    await screen.findByTestId("audit-header");
    expect(screen.queryByTestId("audit-report")).toBeNull();
  });

  it("comparison page offers report export", async () => {
    mockApi({
      ...health,
      [`GET /v1/comparisons/${COMPARISON.id}`]: json(200, COMPARISON),
      [`GET /v1/comparisons/${COMPARISON.id}/findings`]: json(200, { ...page([]), notice: NOTICE }),
      [`GET /v1/comparisons/${COMPARISON.id}/endpoints`]: json(200, {
        ...page([]),
        notice: NOTICE,
      }),
    });
    renderAt(`/comparisons/${COMPARISON.id}`);
    const panel = within(await screen.findByTestId("comparison-report"));
    expect(panel.getByTestId("report-actions")).toHaveAttribute("data-id", COMPARISON.id);
    expect(panel.getByTestId("report-download-pdf")).toBeEnabled();
  });
});
