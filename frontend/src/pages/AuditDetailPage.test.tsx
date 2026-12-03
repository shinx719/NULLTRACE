import { act, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { TARGET, audit } from "../test/fixtures";
import { apiError, deferred, json, mockApi, networkError } from "../test/mockApi";
import { renderAt } from "../test/render";

const ID = audit().id;
const base = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.1.0" }),
  [`GET /v1/targets/${TARGET.id}`]: json(200, TARGET),
};

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("audit detail", () => {
  it("shows a loading state, then the audit", async () => {
    const d = deferred();
    mockApi({ ...base, [`GET /v1/audits/${ID}`]: d.promise });
    renderAt(`/audits/${ID}`);
    expect(screen.getByRole("status")).toHaveTextContent("Загрузка");
    d.resolve(json(200, audit()));
    expect(await screen.findByRole("button", { name: /Запустить/ })).toBeEnabled();
  });

  it("RUNNING: indeterminate indicator, no invented percentage", async () => {
    mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: json(
        200,
        audit({ status: "RUNNING", started_at: "2026-12-03T10:02:00Z" }),
      ),
    });
    renderAt(`/audits/${ID}`);
    const running = await screen.findByTestId("audit-running");
    expect(within(running).getByRole("progressbar")).not.toHaveAttribute("aria-valuenow");
    expect(running.textContent).not.toMatch(/\d+\s*%/);
  });

  it("HTTP 202 on cancel is not treated as CANCELLED", async () => {
    const running = audit({ status: "RUNNING", started_at: "2026-12-03T10:02:00Z" });
    const stopping = { ...running, cancel_requested: true };
    let current = running;
    const api = mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: () => json(200, current),
      [`POST /v1/audits/${ID}/cancel`]: () => {
        current = stopping;
        return json(202, stopping);
      },
    });
    renderAt(`/audits/${ID}`);
    await userEvent.click(await screen.findByRole("button", { name: /Остановить/ }));
    expect(await screen.findByTestId("stop-requested")).toHaveTextContent("Запрошена остановка");
    expect(screen.getByTestId("audit-status")).toHaveAttribute("data-status", "RUNNING");
    expect(screen.queryByText("Отменён")).toBeNull();
    expect(screen.queryByRole("button", { name: /Остановить/ })).toBeNull();
    expect(api.count("POST", `/v1/audits/${ID}/cancel`)).toBe(1);
  });

  it("prevents double submission while a mutation is pending", async () => {
    const d = deferred();
    const api = mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: json(200, audit()),
      [`POST /v1/audits/${ID}/start`]: d.promise,
    });
    renderAt(`/audits/${ID}`);
    const start = await screen.findByRole("button", { name: /Запустить/ });
    await userEvent.click(start);
    await userEvent.click(start);
    expect(start).toBeDisabled();
    expect(api.count("POST", `/v1/audits/${ID}/start`)).toBe(1);
    d.resolve(apiError(503, "EXECUTOR_UNAVAILABLE"));
    const alert = await screen.findByTestId("api-error");
    expect(alert).toHaveAttribute("data-error-code", "EXECUTOR_UNAVAILABLE");
    expect(alert).toHaveTextContent("Исполнитель аудита или движок анализа недоступен");
    expect(alert).not.toHaveTextContent("текст backend");
    expect(api.count("POST", `/v1/audits/${ID}/start`)).toBe(1); // без автоматических повторов
  });

  // H1: неоднозначный результат мутации.
  it("H1.1 POST network error, GET ok: state refreshed, outcome still reported as unknown", async () => {
    let current = audit();
    const api = mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: () => json(200, current),
      [`POST /v1/audits/${ID}/start`]: () => {
        current = audit({ status: "RUNNING" }); // запрос дошёл до backend, ответ потерян
        return networkError();
      },
    });
    renderAt(`/audits/${ID}`);
    await userEvent.click(await screen.findByRole("button", { name: /Запустить/ }));
    const unknown = await screen.findByTestId("sync-unknown");
    expect(unknown).toHaveTextContent("Операция могла быть выполнена");
    expect(screen.getByTestId("audit-status")).toHaveAttribute("data-status", "RUNNING");
    expect(screen.queryByRole("button", { name: /Запустить/ })).toBeNull();
    expect(api.count("POST", `/v1/audits/${ID}/start`)).toBe(1); // без автоматических повторов
  });

  it("H1.2–H1.4 POST and GET fail: actions stay locked on stale state until GET recovers", async () => {
    let getFails = false;
    let current = audit();
    const api = mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: () => (getFails ? networkError() : json(200, current)),
      [`POST /v1/audits/${ID}/start`]: () => {
        getFails = true;
        current = audit({ status: "RUNNING" });
        return networkError();
      },
    });
    renderAt(`/audits/${ID}`);
    await userEvent.click(await screen.findByRole("button", { name: /Запустить/ }));
    const failed = await screen.findByTestId("sync-failed");
    expect(failed).toHaveTextContent("действия заблокированы");
    expect(screen.queryByTestId("sync-unknown")).toBeNull(); // «обновлено» не показывается до успеха
    // Показан устаревший QUEUED, но конфликтующие действия запрещены.
    expect(screen.getByTestId("audit-status")).toHaveAttribute("data-status", "QUEUED");
    expect(screen.getByRole("button", { name: /Запустить/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Отменить/ })).toBeDisabled();
    // Повтор чтения (GET), а не операции.
    getFails = false;
    await userEvent.click(screen.getByRole("button", { name: "Обновить состояние" }));
    expect(await screen.findByTestId("sync-unknown")).toBeInTheDocument();
    expect(screen.getByTestId("audit-status")).toHaveAttribute("data-status", "RUNNING");
    expect(screen.getByRole("button", { name: /Остановить/ })).toBeEnabled();
    expect(api.count("POST", `/v1/audits/${ID}/start`)).toBe(1);
  });

  it("H1 definite refusal followed by a failed refresh also keeps actions locked", async () => {
    let getFails = false;
    mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: () => (getFails ? json(502, "bad gateway") : json(200, audit())),
      [`POST /v1/audits/${ID}/cancel`]: () => {
        getFails = true;
        return apiError(409, "INVALID_STATE_TRANSITION");
      },
    });
    renderAt(`/audits/${ID}`);
    await userEvent.click(await screen.findByRole("button", { name: /Отменить/ }));
    expect(await screen.findByTestId("sync-failed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Запустить/ })).toBeDisabled();
    expect(screen.queryByTestId("sync-unknown")).toBeNull(); // исход определён (409)
  });

  it("polls RUNNING and stops at a terminal status", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const states = [
      audit({ status: "RUNNING" }),
      audit({
        status: "FAILED",
        error_code: "ANALYSIS_FAILED",
        finished_at: "2026-12-03T10:03:00Z",
      }),
    ];
    const api = mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: () => json(200, states.length > 1 ? states.shift() : states[0]),
    });
    renderAt(`/audits/${ID}`);
    await screen.findByTestId("audit-running");
    await act(() => vi.advanceTimersByTimeAsync(2_100));
    expect(await screen.findByTestId("audit-error-code")).toHaveTextContent("ANALYSIS_FAILED");
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(api.count("GET", `/v1/audits/${ID}`)).toBe(2);
    expect(
      screen.getByText("Результаты доступны только для завершённого аудита."),
    ).toBeInTheDocument();
  });

  it("switching audits while a request is pending never shows stale data", async () => {
    const other = audit({ id: "bbbbbbbb-0000-4000-8000-000000000009", mode: "GRAY_BOX" });
    const slowA = deferred();
    mockApi({
      ...base,
      [`GET /v1/audits/${ID}`]: slowA.promise,
      [`GET /v1/audits/${other.id}`]: json(200, other),
    });
    const { router } = renderAt(`/audits/${ID}`);
    await act(() => router.navigate(`/audits/${other.id}`));
    expect(await screen.findByText(other.id)).toBeInTheDocument();
    slowA.resolve(json(200, audit({ status: "COMPLETED" })));
    await act(() => Promise.resolve());
    expect(screen.queryByText(ID)).toBeNull();
    expect(screen.getByTestId("audit-status")).toHaveAttribute("data-status", "QUEUED");
  });

  it("404 shows a clear error with the technical code", async () => {
    mockApi({ ...base, [`GET /v1/audits/${ID}`]: apiError(404, "NOT_FOUND") });
    renderAt(`/audits/${ID}`);
    const alert = await screen.findByTestId("api-error");
    expect(alert).toHaveTextContent("Объект не найден.");
    expect(alert).toHaveTextContent("NOT_FOUND · HTTP 404");
  });
});
