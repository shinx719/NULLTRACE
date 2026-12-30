import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { COMPARISON, TARGET, audit, page } from "../test/fixtures";
import { apiError, deferred, json, mockApi } from "../test/mockApi";
import { renderAt } from "../test/render";
import type { Target } from "../types/api";

const SITE: Target = {
  ...TARGET,
  id: "33333333-3333-4333-8333-333333333333",
  name: "Сайт",
  lab_profile_id: null,
  target_type: "EXTERNAL_SITE",
};
const health = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.1.0" }),
};
const PROFILE = {
  id: "training-lab-v1",
  name: "NULLTRACE Training Lab v1",
  description: "Учебное приложение вымышленной компании.",
  scenario_version: "training-lab-v1/scenario-1",
  supported_modes: ["BLACK_BOX", "GRAY_BOX"],
  available: true,
};

afterEach(() => vi.unstubAllGlobals());

describe("overview", () => {
  it("empty database: zero totals and empty states, no invented results", async () => {
    mockApi({
      ...health,
      "GET /v1/targets": json(200, page([], 0, 200)),
      "GET /v1/audits": json(200, page([], 0, 50)),
      "GET /v1/comparisons": json(200, page([], 0, 5)),
    });
    renderAt("/");
    expect(await screen.findByTestId("total-audits-value")).toHaveTextContent("0");
    expect(screen.getByTestId("total-targets-value")).toHaveTextContent("0");
    expect(screen.getByTestId("total-comparisons-value")).toHaveTextContent("0");
    expect(
      screen.getAllByText("Аудитов пока нет. Создайте цель и запустите аудит.").length,
    ).toBeGreaterThan(0);
    expect(screen.getAllByText("Сравнений пока нет.").length).toBeGreaterThan(0);
  });

  it("uses API totals, not the size of the fetched page", async () => {
    mockApi({
      ...health,
      "GET /v1/targets": json(200, page([TARGET], 1, 200)),
      "GET /v1/audits": json(200, page([audit()], 137, 50)),
      "GET /v1/comparisons": json(200, page([], 0, 5)),
    });
    renderAt("/");
    expect(await screen.findByTestId("total-audits-value")).toHaveTextContent("137");
  });

  it("backend unavailable", async () => {
    mockApi({
      "GET /health": json(502, "bad gateway"),
      "GET /v1/targets": json(502, "bad gateway"),
      "GET /v1/audits": json(502, "bad gateway"),
      "GET /v1/comparisons": json(502, "bad gateway"),
    });
    renderAt("/");
    expect(await screen.findAllByText("недоступен")).not.toHaveLength(0);
    expect((await screen.findAllByTestId("api-error"))[0]).toHaveTextContent("HTTP 502");
  });
});

describe("targets", () => {
  it("lists profiles without readiness claims and handles an empty list", async () => {
    mockApi({
      ...health,
      "GET /v1/lab-profiles": json(200, [PROFILE]),
      "GET /v1/targets": json(200, page([], 0)),
    });
    renderAt("/targets");
    expect(await screen.findByText("Целей пока нет.")).toBeInTheDocument();
    expect(
      screen.getByText(/не означает готовность движка анализа или исполнителя/),
    ).toBeInTheDocument();
    expect(screen.getByText("Зарегистрирован")).toBeInTheDocument();
    // Нет полей для URL, адресов или учётных данных.
    expect(screen.queryByLabelText(/URL|адрес|парол/i)).toBeNull();
  });

  it("creates a target once and shows a name conflict by code", async () => {
    const d = deferred();
    const api = mockApi({
      ...health,
      "GET /v1/lab-profiles": json(200, [PROFILE]),
      "GET /v1/targets": json(200, page([], 0)),
      "POST /v1/targets": d.promise,
    });
    renderAt("/targets");
    await userEvent.type(await screen.findByLabelText("Название"), "Демо");
    const submit = screen.getByRole("button", { name: /Создать цель/ });
    await userEvent.click(submit);
    await userEvent.click(submit);
    expect(api.count("POST", "/v1/targets")).toBe(1);
    expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "Демо",
      lab_profile_id: "training-lab-v1",
    });
    d.resolve(apiError(409, "TARGET_NAME_CONFLICT"));
    expect(await screen.findByText("Цель с таким названием уже существует.")).toBeInTheDocument();
  });

  it("paginates through the API", async () => {
    const api = mockApi({
      ...health,
      "GET /v1/lab-profiles": json(200, [PROFILE]),
      "GET /v1/targets": (c) => json(200, page([TARGET], 60, 25, Number(c.query.get("offset")))),
    });
    renderAt("/targets");
    expect(await screen.findByTestId("pagination-range")).toHaveTextContent("1–25 из 60");
    await userEvent.click(screen.getByRole("button", { name: /Вперёд/ }));
    expect(await screen.findByText("26–50 из 60")).toBeInTheDocument();
    expect(api.calls.at(-1)?.query.get("offset")).toBe("25");
  });
});

describe("external site", () => {
  it("is listed without a way to audit it", async () => {
    mockApi({
      ...health,
      "GET /v1/lab-profiles": json(200, [PROFILE]),
      "GET /v1/targets": json(200, page([SITE], 1)),
      [`GET /v1/targets/${SITE.id}`]: json(200, SITE),
    });
    const { unmount } = renderAt("/targets");
    expect(await screen.findByText("Внешний сайт")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Новый аудит" })).toBeNull();
    unmount();
    renderAt(`/targets/${SITE.id}`);
    expect(await screen.findByText(/аудит в этой версии невозможен/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Новый аудит" })).toBeNull();
  });
});

describe("audits", () => {
  it("offers only enabled targets", async () => {
    mockApi({
      ...health,
      "GET /v1/targets": json(
        200,
        page(
          [
            TARGET,
            {
              ...TARGET,
              id: "22222222-2222-4222-8222-222222222222",
              name: "Отключённая",
              enabled: false,
            },
            { ...SITE },
          ],
          3,
          200,
        ),
      ),
      "GET /v1/audits": json(200, page([], 0)),
    });
    renderAt("/audits");
    const select = await screen.findByLabelText("Цель");
    const options = within(select)
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(options).toEqual(["Выберите цель", TARGET.name]);
    expect(screen.getByText("Аудитов пока нет.")).toBeInTheDocument();
  });
});

describe("comparison creation", () => {
  const b = audit({
    status: "COMPLETED",
    mode: "BLACK_BOX",
    engine_version: "zap/1",
    scenario_version: "s/1",
  });
  const c = audit({
    id: "aaaaaaaa-0000-4000-8000-000000000002",
    status: "COMPLETED",
    mode: "GRAY_BOX",
    engine_version: "zap/1",
    scenario_version: "s/1",
  });
  const running = audit({ id: "aaaaaaaa-0000-4000-8000-000000000003", status: "RUNNING" });
  const foreign = audit({
    id: "aaaaaaaa-0000-4000-8000-000000000004",
    status: "COMPLETED",
    target_id: "33333333-3333-4333-8333-333333333333",
  });
  const routes = {
    ...health,
    "GET /v1/targets": json(200, page([TARGET], 1, 200)),
    "GET /v1/audits": json(200, page([running, c, b, foreign], 4, 200)),
    "GET /v1/comparisons": json(200, page([], 0)),
  };

  async function choose() {
    renderAt(`/comparisons?target=${TARGET.id}`);
    const baseline = await screen.findByLabelText("Baseline");
    await waitFor(() => expect(within(baseline).getAllByRole("option")).toHaveLength(3));
    await userEvent.selectOptions(baseline, b.id);
    await userEvent.selectOptions(screen.getByLabelText("Candidate"), c.id);
  }

  it("lists only completed audits of the chosen target and swaps roles", async () => {
    mockApi(routes);
    await choose();
    await userEvent.click(screen.getByRole("button", { name: "Поменять местами" }));
    expect(screen.getByLabelText("Baseline")).toHaveValue(c.id);
    expect(screen.getByLabelText("Candidate")).toHaveValue(b.id);
  });

  it("explains incompatibility by error code and reasons", async () => {
    mockApi({
      ...routes,
      "POST /v1/comparisons": apiError(409, "AUDITS_INCOMPATIBLE", [
        { loc: [], type: "ENGINE_VERSION_MISMATCH" },
        { loc: [], type: "NORMALIZATION_VERSION_UNSUPPORTED" },
      ]),
    });
    await choose();
    await userEvent.click(screen.getByRole("button", { name: /Сравнить/ }));
    const alert = await screen.findByTestId("api-error");
    expect(alert).toHaveTextContent("Аудиты несовместимы для сравнения.");
    expect(alert).toHaveTextContent("различаются версии движка анализа");
    expect(alert).toHaveTextContent("аудиты, завершённые до T-016");
  });

  it("HTTP 200 opens the existing comparison", async () => {
    mockApi({
      ...routes,
      "POST /v1/comparisons": json(200, COMPARISON),
      [`GET /v1/comparisons/${COMPARISON.id}`]: json(200, COMPARISON),
      [`GET /v1/comparisons/${COMPARISON.id}/findings`]: json(200, {
        ...page([], 0),
        notice: COMPARISON.notice,
      }),
    });
    await choose();
    await userEvent.click(screen.getByRole("button", { name: /Сравнить/ }));
    expect(await screen.findByTestId("comparison-existing")).toHaveTextContent("уже существовало");
  });
});
