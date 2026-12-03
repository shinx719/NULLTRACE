// H1/H2: неоднозначные и устаревшие результаты изменяющих запросов на страницах создания.
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Audit, Target } from "../types/api";
import { COMPARISON, TARGET, audit, page } from "../test/fixtures";
import { deferred, json, mockApi, networkError } from "../test/mockApi";
import { renderAt } from "../test/render";

const PROFILE = {
  id: "training-lab-v1",
  name: "NULLTRACE Training Lab v1",
  description: "Учебное приложение вымышленной компании.",
  scenario_version: "training-lab-v1/scenario-1",
  supported_modes: ["BLACK_BOX", "GRAY_BOX"],
  available: true,
};
const base = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.1.0" }),
  "GET /v1/lab-profiles": json(200, [PROFILE]),
};

afterEach(() => vi.unstubAllGlobals());

const nav = () => screen.getByRole("navigation", { name: "Основная навигация" });

describe("H2: stale mutation callbacks", () => {
  it("delayed audit creation does not redirect after the user left; the audit is in history later", async () => {
    const created = audit({ id: "dddddddd-0000-4000-8000-000000000001" });
    const post = deferred();
    let audits: Audit[] = [];
    mockApi({
      ...base,
      "GET /v1/targets": json(200, page([TARGET], 1, 200)),
      "GET /v1/audits": () => json(200, page(audits, audits.length)),
      "POST /v1/audits": post.promise,
    });
    const { router } = renderAt(`/audits?target=${TARGET.id}`);
    await waitFor(() => expect(screen.getByLabelText("Цель")).toHaveValue(TARGET.id));
    await userEvent.click(screen.getByRole("button", { name: /Создать аудит/ }));
    await userEvent.click(within(nav()).getByRole("link", { name: "Цели" }));
    expect(router.state.location.pathname).toBe("/targets");

    audits = [created];
    post.resolve(json(201, created));
    await act(() => post.promise.then(() => undefined));
    await act(() => Promise.resolve());
    expect(router.state.location.pathname).toBe("/targets");
    expect(screen.getByRole("heading", { name: "Цели" })).toBeInTheDocument();

    await userEvent.click(within(nav()).getByRole("link", { name: "Аудиты" }));
    const row = await screen.findByTestId("audit-row");
    expect(row).toHaveAttribute("data-audit-id", created.id);
  });

  it("delayed comparison creation does not redirect after the user left", async () => {
    const b = audit({ status: "COMPLETED", engine_version: "zap/1", scenario_version: "s/1" });
    const c = audit({
      id: COMPARISON.candidate.id,
      status: "COMPLETED",
      mode: "GRAY_BOX",
      engine_version: "zap/1",
      scenario_version: "s/1",
    });
    const post = deferred();
    let comparisons: unknown[] = [];
    mockApi({
      ...base,
      "GET /v1/targets": json(200, page([TARGET], 1, 200)),
      "GET /v1/audits": json(200, page([c, b], 2, 200)),
      "GET /v1/comparisons": () => json(200, page(comparisons, comparisons.length)),
      "POST /v1/comparisons": post.promise,
    });
    const { router } = renderAt(`/comparisons?target=${TARGET.id}&candidate=${c.id}`);
    const baseline = await screen.findByLabelText("Baseline");
    await waitFor(() => expect(within(baseline).getAllByRole("option")).toHaveLength(3));
    await userEvent.selectOptions(baseline, b.id);
    await userEvent.click(screen.getByRole("button", { name: /Сравнить/ }));
    await userEvent.click(within(nav()).getByRole("link", { name: "Аудиты" }));

    comparisons = [COMPARISON];
    post.resolve(json(201, COMPARISON));
    await act(() => post.promise.then(() => undefined));
    await act(() => Promise.resolve());
    expect(router.state.location.pathname).toBe("/audits");

    await userEvent.click(within(nav()).getByRole("link", { name: "Сравнения" }));
    expect(await screen.findByTestId("comparison-row")).toBeInTheDocument();
  });
});

describe("H1: ambiguous creation and target update", () => {
  it("ambiguous audit creation: no redirect, no retry, re-send only after the user checked the list", async () => {
    let auditsReads = 0;
    const api = mockApi({
      ...base,
      "GET /v1/targets": json(200, page([TARGET], 1, 200)),
      "GET /v1/audits": () => {
        auditsReads += 1;
        return json(200, page([], 0));
      },
      "POST /v1/audits": () => networkError(),
    });
    const { router } = renderAt(`/audits?target=${TARGET.id}`);
    await waitFor(() => expect(screen.getByLabelText("Цель")).toHaveValue(TARGET.id));
    const submit = screen.getByRole("button", { name: /Создать аудит/ });
    await userEvent.click(submit);
    const notice = await screen.findByTestId("create-unknown");
    expect(notice).toHaveTextContent("аудит мог быть создан");
    expect(router.state.location.pathname).toBe("/audits");
    await waitFor(() => expect(auditsReads).toBe(2)); // список перечитан
    expect(submit).toBeDisabled();
    await userEvent.click(within(notice).getByRole("button", { name: /Я проверил список/ }));
    expect(submit).toBeEnabled();
    expect(api.count("POST", "/v1/audits")).toBe(1);
  });

  it("ambiguous target creation with failed list refresh offers a GET retry before re-sending", async () => {
    let listFails = false;
    const api = mockApi({
      ...base,
      "GET /v1/targets": () => (listFails ? networkError() : json(200, page([], 0))),
      "POST /v1/targets": () => {
        listFails = true;
        return networkError();
      },
    });
    renderAt("/targets");
    await userEvent.type(await screen.findByLabelText("Название"), "Демо");
    await userEvent.click(screen.getByRole("button", { name: /Создать цель/ }));
    const notice = await screen.findByTestId("create-unknown");
    await waitFor(() =>
      expect(within(notice).getByRole("button", { name: "Обновить состояние" })).toBeVisible(),
    );
    expect(within(notice).getByRole("button", { name: /Я проверил список/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Создать цель/ })).toBeDisabled();
    listFails = false;
    await userEvent.click(within(notice).getByRole("button", { name: "Обновить состояние" }));
    await waitFor(() =>
      expect(within(notice).getByRole("button", { name: /Я проверил список/ })).toBeEnabled(),
    );
    expect(api.count("POST", "/v1/targets")).toBe(1);
  });

  it("target enable/disable is locked until a confirmed refresh after an ambiguous PATCH", async () => {
    let target: Target = TARGET;
    let listFails = false;
    const api = mockApi({
      ...base,
      "GET /v1/targets": () => (listFails ? networkError() : json(200, page([target], 1))),
      [`PATCH /v1/targets/${TARGET.id}`]: () => {
        target = { ...TARGET, enabled: false };
        listFails = true;
        return networkError();
      },
    });
    renderAt("/targets");
    const row = await screen.findByTestId("target-row");
    await userEvent.click(within(row).getByRole("button", { name: /Отключить/ }));
    expect(await within(row).findByTestId("sync-failed")).toBeInTheDocument();
    expect(within(row).getByRole("button", { name: /Отключить/ })).toBeDisabled(); // устаревшее «включена»
    listFails = false;
    await userEvent.click(within(row).getByRole("button", { name: "Обновить состояние" }));
    expect(await within(row).findByTestId("sync-unknown")).toBeInTheDocument();
    expect(within(row).getByTestId("target-state")).toHaveTextContent("Отключена");
    expect(within(row).getByRole("button", { name: /Включить/ })).toBeEnabled();
    expect(api.count("PATCH", `/v1/targets/${TARGET.id}`)).toBe(1);
  });
});
