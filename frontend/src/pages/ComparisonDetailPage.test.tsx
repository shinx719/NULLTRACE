import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { COMPARISON, FINDING_DIFF, NOTICE, page } from "../test/fixtures";
import { apiError, json, mockApi, type Call } from "../test/mockApi";
import { renderAt } from "../test/render";

const ID = COMPARISON.id;
const health = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.1.0" }),
};

afterEach(() => vi.unstubAllGlobals());

function findings(call: Call) {
  const offset = Number(call.query.get("offset"));
  const items = offset === 0 ? [FINDING_DIFF] : [];
  return json(200, { ...page(items, 30, 25, offset), notice: NOTICE });
}

describe("comparison detail", () => {
  it("shows API metrics, REQ-027 notice and undefined relative change", async () => {
    mockApi({
      ...health,
      [`GET /v1/comparisons/${ID}`]: json(200, COMPARISON),
      [`GET /v1/comparisons/${ID}/findings`]: findings,
    });
    renderAt(`/comparisons/${ID}`);
    const notice = await screen.findByTestId("req027-notice");
    expect(notice).toHaveAttribute("data-notice-code", "ABSENCE_IS_NOT_REMEDIATION");
    expect(notice).toHaveTextContent("не означает устранения уязвимости");
    expect(notice).toHaveTextContent("2xx не является доказательством нарушения авторизации");
    expect(screen.getByTestId("set-endpoints-jaccard")).toHaveTextContent("0,727273");
    expect(screen.getByTestId("set-endpoints-relative")).toHaveTextContent("+37,5 %");
    expect(screen.getByTestId("set-findings-relative")).toHaveTextContent(
      "Не определено (baseline = 0)",
    );
    expect(screen.getByTestId("m-endpoints-value")).toHaveTextContent("8 → 11");
    const high = screen.getAllByTestId("severity-row").find((r) => r.dataset.severity === "HIGH");
    expect(high && within(high).getByTestId("severity-relative")).toHaveTextContent(
      "Не определено (baseline = 0)",
    );
    const text = document.body.textContent ?? "";
    expect(text).not.toMatch(/NaN|Infinity|устранено|исправлено|FIXED|RESOLVED|REMEDIATED/);
  });

  it("renders numeric and NULL CWE variants of the same status (F1/G1)", async () => {
    mockApi({
      ...health,
      [`GET /v1/comparisons/${ID}`]: json(200, COMPARISON),
      [`GET /v1/comparisons/${ID}/findings`]: findings,
    });
    renderAt(`/comparisons/${ID}`);
    const item = await screen.findByTestId("cmp-finding-item");
    await userEvent.click(within(item).getByText(FINDING_DIFF.title));
    const appeared = within(item).getByTestId("appeared-variants");
    const cwes = within(appeared)
      .getAllByTestId("variant-cwe")
      .map((c) => c.textContent);
    expect(cwes).toEqual(["CWE-693", "не указан"]); // порядок API сохраняется
    expect(within(item).getByTestId("disappeared-variants")).toHaveTextContent("CWE-693");
    expect(within(item).getByTestId("changed-fields")).toHaveTextContent("варианты наблюдения");
  });

  it("filters and paginates through the API", async () => {
    const api = mockApi({
      ...health,
      [`GET /v1/comparisons/${ID}`]: json(200, COMPARISON),
      [`GET /v1/comparisons/${ID}/findings`]: findings,
      [`GET /v1/comparisons/${ID}/endpoints`]: json(200, { ...page([], 0), notice: NOTICE }),
    });
    renderAt(`/comparisons/${ID}`);
    await screen.findByTestId("cmp-finding-item");
    await userEvent.click(screen.getByRole("radio", { name: "Изменившиеся общие" }));
    await waitFor(() => {
      const last = api.calls.filter((c) => c.path.endsWith("/findings")).at(-1);
      expect(last?.query.getAll("group")).toEqual(["COMMON"]);
      expect(last?.query.get("changed")).toBe("true");
    });
    await userEvent.click(screen.getByRole("button", { name: "High", pressed: false }));
    await waitFor(() => {
      const last = api.calls.filter((c) => c.path.endsWith("/findings")).at(-1);
      expect(last?.query.getAll("severity")).toEqual(["HIGH"]);
    });
    await userEvent.click(screen.getByRole("button", { name: /Вперёд/ }));
    await waitFor(() => {
      const last = api.calls.filter((c) => c.path.endsWith("/findings")).at(-1);
      expect(last?.query.get("offset")).toBe("25");
    });
    await userEvent.click(screen.getByRole("tab", { name: "Endpoints" }));
    expect(await screen.findByText("Нет элементов, соответствующих фильтру.")).toBeInTheDocument();
    const ep = api.calls.filter((c) => c.path.endsWith("/endpoints")).at(-1);
    expect(ep?.query.get("offset")).toBe("0");
  });

  it("explains an unsupported comparison version", async () => {
    mockApi({
      ...health,
      [`GET /v1/comparisons/${ID}`]: apiError(409, "COMPARISON_VERSION_UNSUPPORTED"),
    });
    renderAt(`/comparisons/${ID}`);
    const alert = await screen.findByTestId("api-error");
    expect(alert).toHaveTextContent("другой версией алгоритма");
    expect(alert).toHaveTextContent("COMPARISON_VERSION_UNSUPPORTED");
  });
});
