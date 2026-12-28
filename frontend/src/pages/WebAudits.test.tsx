import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { COMPARISON, TARGET, audit, page } from "../test/fixtures";
import { apiError, json, mockApi, networkError } from "../test/mockApi";
import { renderAt } from "../test/render";
import type { Revision, ScopeStatus, Target, WebStand } from "../types/api";

const health = {
  "GET /health": json(200, { status: "ok", service: "nulltrace-backend", version: "0.2.0" }),
};
const WEB: Target = {
  ...TARGET,
  name: "Каталог",
  lab_profile_id: null,
  target_type: "WEB_APPLICATION",
  stand_id: "catalog",
};
const STAND: WebStand = {
  stand_id: "catalog",
  display_name: "Стенд каталога",
  manifest_digest: "sha256:m1",
  routes: [
    { route_id: "home", method: "GET", path_template: "/" },
    { route_id: "orders", method: "GET", path_template: "/orders" },
  ],
  auth_supported: true,
};
const revision = (status: ScopeStatus): Revision => ({
  id: "dddddddd-0000-4000-8000-000000000001",
  target_id: WEB.id,
  revision_no: 1,
  status,
  manifest_digest: "sha256:m1",
  declared_at: "2026-12-03T10:00:00Z",
  approved_at: status === "DRAFT" ? null : "2026-12-03T10:01:00Z",
  revoked_at: status === "REVOKED" ? "2026-12-03T10:02:00Z" : null,
  routes: STAND.routes,
});
const REV = `/v1/targets/${WEB.id}/revisions`;

afterEach(() => vi.unstubAllGlobals());

describe("web target", () => {
  it("is created only from the stand and routes of the manifest, after the declaration", async () => {
    const m = mockApi({
      ...health,
      "GET /v1/lab-profiles": json(200, []),
      "GET /v1/web-stands": json(200, [STAND]),
      "GET /v1/targets": json(200, page([], 0)),
      "POST /v1/targets": json(201, WEB),
    });
    renderAt("/targets");
    const user = userEvent.setup();
    const panel = within(await screen.findByTestId("create-target"));
    await user.selectOptions(await panel.findByLabelText("Тип цели"), "web");
    await user.type(panel.getByLabelText("Название"), "Каталог");
    const submit = panel.getByRole("button", { name: "Создать цель" });
    await user.click(panel.getByRole("checkbox", { name: /\/orders/ }));
    await user.click(panel.getByRole("checkbox", { name: /^GET ?\/$/ }));
    expect(submit).toBeDisabled(); // без декларации
    await user.click(panel.getByRole("checkbox", { name: /собственный тестовый стенд/ }));
    await user.click(submit);
    await panel.findByText("Цель создана.");
    expect(m.calls.find((c) => c.method === "POST")?.body).toEqual({
      name: "Каталог",
      target_type: "WEB_APPLICATION",
      stand_id: "catalog",
      route_ids: ["home", "orders"],
      declaration: true,
    });
    expect(panel.queryByLabelText(/URL|адрес|парол/i)).toBeNull();
  });
});

describe("scope", () => {
  const routes = (status: () => ScopeStatus) => ({
    ...health,
    [`GET /v1/targets/${WEB.id}`]: json(200, WEB),
    "GET /v1/web-stands": json(200, [STAND]),
    [`GET ${REV}`]: () => json(200, [revision(status())]),
  });

  it("approves a draft; revocation needs a confirmation", async () => {
    let status: ScopeStatus = "DRAFT";
    const id = revision("DRAFT").id;
    const m = mockApi({
      ...routes(() => status),
      [`POST ${REV}/${id}/approve`]: () => {
        status = "APPROVED";
        return json(200, revision(status));
      },
      [`POST ${REV}/${id}/revoke`]: () => {
        status = "REVOKED";
        return json(200, { revision: revision(status), stop_requested: 1 });
      },
    });
    renderAt(`/targets/${WEB.id}`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Утвердить" }));
    await waitFor(() =>
      expect(screen.getByTestId("revision")).toHaveAttribute("data-status", "APPROVED"),
    );
    await user.click(await screen.findByRole("button", { name: "Отозвать" }));
    expect(m.count("POST", `${REV}/${id}/revoke`)).toBe(0);
    expect(screen.getByTestId("revoke-confirm")).toHaveTextContent("Отзыв необратим");
    await user.click(screen.getByRole("button", { name: "Отозвать область" }));
    await waitFor(() =>
      expect(screen.getByTestId("revision")).toHaveAttribute("data-status", "REVOKED"),
    );
    expect(screen.getByText(/остановка выполняющихся аудитов: 1/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Утвердить" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Отозвать" })).toBeNull();
  });

  it("shows the refusal and keeps the revision as a draft", async () => {
    mockApi({
      ...routes(() => "DRAFT"),
      [`POST ${REV}/${revision("DRAFT").id}/approve`]: apiError(409, "ADMISSION_REJECTED"),
    });
    renderAt(`/targets/${WEB.id}`);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Утвердить" }));
    expect(await screen.findByTestId("api-error")).toHaveTextContent(
      "Исполнитель не допустил ревизию области.",
    );
    expect(screen.getByTestId("revision")).toHaveAttribute("data-status", "DRAFT");
  });

  it("does not repeat a revocation with an unknown outcome", async () => {
    const id = revision("APPROVED").id;
    const m = mockApi({
      ...routes(() => "APPROVED"),
      [`POST ${REV}/${id}/revoke`]: () => networkError(),
    });
    renderAt(`/targets/${WEB.id}`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Отозвать" }));
    await user.click(screen.getByRole("button", { name: "Отозвать область" }));
    expect(await screen.findByTestId("sync-unknown")).toBeInTheDocument();
    expect(m.count("POST", `${REV}/${id}/revoke`)).toBe(1);
  });
});

describe("web audits", () => {
  it("GRAY_BOX sends the auth profile, BLACK_BOX does not", async () => {
    const created = audit({ target_id: WEB.id, mode: "GRAY_BOX" });
    const m = mockApi({
      ...health,
      "GET /v1/targets": json(200, page([WEB], 1, 200)),
      "GET /v1/audits": json(200, page([], 0)),
      [`GET /v1/targets/${WEB.id}/auth-profiles`]: json(200, [
        {
          id: "eeeeeeee-0000-4000-8000-000000000001",
          target_id: WEB.id,
          manifest_digest: "sha256:m1",
          auth_kind: "FORM_LOGIN",
          secret_slot: "catalog-user",
        },
      ]),
      "POST /v1/audits": json(201, created),
      [`GET /v1/audits/${created.id}`]: json(200, created),
      [`GET /v1/targets/${WEB.id}`]: json(200, WEB),
    });
    renderAt(`/audits?target=${WEB.id}`);
    const user = userEvent.setup();
    const panel = within(await screen.findByTestId("create-audit"));
    expect(await panel.findByText(/Без входа: маршруты/)).toBeInTheDocument();
    expect(m.count("GET", `/v1/targets/${WEB.id}/auth-profiles`)).toBe(0);
    await user.click(panel.getByRole("radio", { name: /Gray Box/ }));
    expect(await panel.findByLabelText("Профиль аутентификации")).toHaveTextContent("catalog-user");
    await user.click(panel.getByRole("button", { name: "Создать аудит" }));
    await screen.findByTestId("audit-header");
    expect(m.calls.find((c) => c.method === "POST")?.body).toEqual({
      target_id: WEB.id,
      mode: "GRAY_BOX",
      auth_profile_id: "eeeeeeee-0000-4000-8000-000000000001",
    });
  });

  it("shows the session state, the warning and the auth failure code", async () => {
    const a = audit({
      target_id: WEB.id,
      mode: "GRAY_BOX",
      status: "FAILED",
      error_code: "AUTH_FAILED",
      session_state: "NOT_TERMINATED",
    });
    mockApi({
      ...health,
      [`GET /v1/audits/${a.id}`]: json(200, a),
      [`GET /v1/targets/${WEB.id}`]: json(200, WEB),
    });
    renderAt(`/audits/${a.id}`);
    expect(await screen.findByTestId("audit-session")).toHaveAttribute(
      "data-state",
      "NOT_TERMINATED",
    );
    expect(screen.getByTestId("session-not-terminated")).toHaveTextContent(
      "SESSION_NOT_TERMINATED",
    );
    expect(screen.getByTestId("audit-error-code")).toHaveTextContent("тестовой сессии");
  });

  it("keeps authentication requests in their own tab", async () => {
    const a = audit({
      target_id: WEB.id,
      mode: "GRAY_BOX",
      status: "COMPLETED",
      session_state: "TERMINATED",
    });
    const m = mockApi({
      ...health,
      [`GET /v1/audits/${a.id}`]: json(200, a),
      [`GET /v1/targets/${WEB.id}`]: json(200, WEB),
      [`GET /v1/audits/${a.id}/summary`]: json(200, {
        audit_id: a.id,
        mode: "GRAY_BOX",
        engine_version: "zap/test",
        scenario_version: null,
        normalization_version: "nulltrace-norm/2",
        http_observations: 2,
        unique_endpoints: 2,
        observations_by_class: {},
        unique_endpoints_by_class: {},
        findings: 0,
        findings_by_severity: {},
        findings_by_confidence: {},
        unique_rules: 0,
        service_endpoints: 1,
        service_findings: 0,
      }),
      [`GET /v1/audits/${a.id}/findings`]: json(200, page([], 0)),
      [`GET /v1/audits/${a.id}/endpoints`]: json(200, {
        ...page([
          {
            method: "POST",
            path: "/login",
            statuses: [303],
            classes: ["REDIRECT"],
            success: false,
            redirect: true,
            access_denied: false,
          },
        ]),
        http_observations: 1,
      }),
    });
    renderAt(`/audits/${a.id}`);
    await userEvent.setup().click(await screen.findByRole("tab", { name: /Аутентификация/ }));
    const tab = within(await screen.findByTestId("audit-service"));
    expect(await tab.findByText("/login")).toBeInTheDocument();
    expect(tab.getByText("На служебных действиях находок нет.")).toBeInTheDocument();
    const service = m.calls.filter((c) => c.query.get("service") === "true").map((c) => c.path);
    expect(service.sort()).toEqual([`/v1/audits/${a.id}/endpoints`, `/v1/audits/${a.id}/findings`]);
  });
});

describe("web comparison", () => {
  it("shows notices and the service group separately", async () => {
    const c = {
      ...COMPARISON,
      algorithm_version: "nulltrace-diff/2",
      notices: [
        { code: "ACCESS_LEVEL_DIFFERENCE", message: "текст API" },
        { code: "SCOPE_REVOKED_AFTER_AUDIT", message: "текст API" },
      ],
      service_endpoints: 3,
      service_findings: 1,
    };
    const m = mockApi({
      ...health,
      [`GET /v1/comparisons/${c.id}`]: json(200, c),
      [`GET /v1/comparisons/${c.id}/findings`]: json(200, { ...page([], 0), notice: c.notice }),
      [`GET /v1/comparisons/${c.id}/endpoints`]: json(200, { ...page([], 0), notice: c.notice }),
    });
    renderAt(`/comparisons/${c.id}`);
    const notices = await screen.findAllByTestId("comparison-notice");
    expect(notices[0]).toHaveTextContent("разным уровнем доступа");
    expect(notices[1]).toHaveTextContent("SCOPE_REVOKED_AFTER_AUDIT");
    expect(screen.getByTestId("req027-notice")).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole("tab", { name: "Аутентификация" }));
    await screen.findByTestId("cmp-service");
    await waitFor(() =>
      expect(m.calls.filter((x) => x.query.get("service") === "true")).toHaveLength(2),
    );
  });
});
