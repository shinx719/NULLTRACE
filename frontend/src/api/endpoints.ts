// Вызовы REST API. Метрики не пересчитываются на клиенте — только передаются из ответов backend.
import {
  API_PREFIX,
  buildQuery,
  request,
  requestFile,
  type ApiResponse,
  type RequestOptions,
} from "./client";
import type {
  Audit,
  AuditMode,
  AuthProfile,
  Comparison,
  ComparisonListItem,
  Confidence,
  DiffGroup,
  DiffPage,
  EndpointDiff,
  EndpointResultPage,
  Finding,
  FindingDiff,
  Health,
  LabProfile,
  Page,
  ResultSummary,
  Revision,
  Severity,
  Target,
  WebStand,
} from "../types/api";

export const MAX_PAGE_LIMIT = 200;
/** Предел полной выборки справочных списков (цели и аудиты для выбора), чтобы не делать неограниченных запросов. */
export const MAX_COLLECT_PAGES = 10;

type Sig = AbortSignal | undefined;

const get = async <T>(path: string, signal: Sig, query?: RequestOptions["query"]) =>
  (await request<T>(path, { signal, query })).data;

const revisionsPath = (targetId: string) => `/v1/targets/${encodeURIComponent(targetId)}/revisions`;

/** Учебная цель — профиль лаборатории; веб-цель — стенд и маршруты из манифеста оператора. */
export type TargetCreate =
  | { name: string; lab_profile_id: string }
  | {
      name: string;
      target_type: "WEB_APPLICATION";
      stand_id: string;
      route_ids: string[];
      declaration: true;
    };

export const api = {
  health: (signal?: Sig) => get<Health>("/health", signal),
  labProfiles: (signal?: Sig) => get<LabProfile[]>("/v1/lab-profiles", signal),

  targets: (limit: number, offset: number, signal?: Sig) =>
    get<Page<Target>>("/v1/targets", signal, { limit, offset }),
  target: (id: string, signal?: Sig) =>
    get<Target>(`/v1/targets/${encodeURIComponent(id)}`, signal),
  createTarget: (body: TargetCreate) => request<Target>("/v1/targets", { method: "POST", body }),
  updateTarget: (id: string, body: { name?: string; enabled?: boolean }) =>
    request<Target>(`/v1/targets/${encodeURIComponent(id)}`, { method: "PATCH", body }),

  webStands: (signal?: Sig) => get<WebStand[]>("/v1/web-stands", signal),
  revisions: (targetId: string, signal?: Sig) => get<Revision[]>(revisionsPath(targetId), signal),
  createRevision: (targetId: string, routeIds: string[]) =>
    request<Revision>(revisionsPath(targetId), {
      method: "POST",
      body: { route_ids: routeIds, declaration: true },
    }),
  approveRevision: (targetId: string, id: string) =>
    request<Revision>(`${revisionsPath(targetId)}/${encodeURIComponent(id)}/approve`, {
      method: "POST",
    }),
  revokeRevision: (targetId: string, id: string) =>
    request<{ revision: Revision; stop_requested: number }>(
      `${revisionsPath(targetId)}/${encodeURIComponent(id)}/revoke`,
      { method: "POST" },
    ),
  authProfiles: (targetId: string, signal?: Sig) =>
    get<AuthProfile[]>(`/v1/targets/${encodeURIComponent(targetId)}/auth-profiles`, signal),

  audits: (limit: number, offset: number, signal?: Sig) =>
    get<Page<Audit>>("/v1/audits", signal, { limit, offset }),
  audit: (id: string, signal?: Sig) => get<Audit>(`/v1/audits/${encodeURIComponent(id)}`, signal),
  createAudit: (body: { target_id: string; mode: AuditMode; auth_profile_id?: string }) =>
    request<Audit>("/v1/audits", { method: "POST", body }),
  startAudit: (id: string): Promise<ApiResponse<Audit>> =>
    request<Audit>(`/v1/audits/${encodeURIComponent(id)}/start`, { method: "POST" }),
  cancelAudit: (id: string): Promise<ApiResponse<Audit>> =>
    request<Audit>(`/v1/audits/${encodeURIComponent(id)}/cancel`, { method: "POST" }),

  auditSummary: (id: string, signal?: Sig) =>
    get<ResultSummary>(`/v1/audits/${encodeURIComponent(id)}/summary`, signal),
  auditEndpoints: (
    id: string,
    q: { limit: number; offset: number; service?: boolean },
    signal?: Sig,
  ) => get<EndpointResultPage>(`/v1/audits/${encodeURIComponent(id)}/endpoints`, signal, q),
  auditFindings: (
    id: string,
    q: {
      limit: number;
      offset: number;
      severity: Severity[];
      confidence: Confidence[];
      service?: boolean;
    },
    signal?: Sig,
  ) => get<Page<Finding>>(`/v1/audits/${encodeURIComponent(id)}/findings`, signal, q),

  comparisons: (
    q: { limit: number; offset: number; target_id?: string; audit_id?: string },
    signal?: Sig,
  ) => get<Page<ComparisonListItem>>("/v1/comparisons", signal, q),
  comparison: (id: string, signal?: Sig) =>
    get<Comparison>(`/v1/comparisons/${encodeURIComponent(id)}`, signal),
  createComparison: (body: { baseline_audit_id: string; candidate_audit_id: string }) =>
    request<Comparison>("/v1/comparisons", { method: "POST", body }),
  comparisonEndpoints: (
    id: string,
    q: {
      limit: number;
      offset: number;
      group: DiffGroup[];
      changed?: boolean;
      service?: boolean;
    },
    signal?: Sig,
  ) =>
    get<DiffPage<EndpointDiff>>(`/v1/comparisons/${encodeURIComponent(id)}/endpoints`, signal, q),
  comparisonFindings: (
    id: string,
    q: {
      limit: number;
      offset: number;
      group: DiffGroup[];
      severity: Severity[];
      changed?: boolean;
      service?: boolean;
    },
    signal?: Sig,
  ) => get<DiffPage<FindingDiff>>(`/v1/comparisons/${encodeURIComponent(id)}/findings`, signal, q),
};

export interface Collected<T> {
  items: T[];
  total: number;
  /** Выборка неполная: достигнут предел MAX_COLLECT_PAGES. */
  truncated: boolean;
}

/** Полная выборка списка по страницам (для справочников выбора), с ограничением числа запросов. */
export async function collectAll<T extends { id: string }>(
  fetchPage: (limit: number, offset: number, signal?: Sig) => Promise<Page<T>>,
  signal?: Sig,
): Promise<Collected<T>> {
  const items: T[] = [];
  const seen = new Set<string>();
  let total = 0;
  for (let i = 0; i < MAX_COLLECT_PAGES; i++) {
    const page = await fetchPage(MAX_PAGE_LIMIT, i * MAX_PAGE_LIMIT, signal);
    total = page.total;
    // Между запросами список может сдвинуться (новые записи сверху): дубликаты отбрасываются.
    for (const item of page.items) {
      if (seen.has(item.id)) continue;
      seen.add(item.id);
      items.push(item);
    }
    if (page.items.length === 0 || items.length >= total) {
      return { items, total, truncated: false };
    }
  }
  return { items, total, truncated: items.length < total };
}

// --- отчёты (T-019, D-023) ---------------------------------------------------------------------

export type ReportKind = "audit" | "comparison";
export type ReportFormat = "html" | "pdf" | "json";
export const REPORT_FORMATS: readonly ReportFormat[] = ["html", "pdf", "json"];

const reportPath = (kind: ReportKind, id: string) =>
  `/v1/${kind === "audit" ? "audits" : "comparisons"}/${encodeURIComponent(id)}/report`;

/** Адрес отчёта для открытия в новой вкладке (документ отдаёт backend со своей CSP). */
export function reportUrl(kind: ReportKind, id: string, format: ReportFormat): string {
  return `${API_PREFIX}${reportPath(kind, id)}${buildQuery({ format })}`;
}

/** Имя файла — как у backend: фиксированный префикс, тип и идентификатор (без названия цели). */
export function reportFilename(kind: ReportKind, id: string, format: ReportFormat): string {
  return `nulltrace-${kind}-report-${id}.${format}`;
}

export function downloadReport(kind: ReportKind, id: string, format: ReportFormat): Promise<Blob> {
  return requestFile(reportPath(kind, id), { query: { format, download: true } });
}
