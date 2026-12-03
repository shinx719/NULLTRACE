// Вызовы REST API. Метрики не пересчитываются на клиенте — только передаются из ответов backend.
import { request, type ApiResponse, type RequestOptions } from "./client";
import type {
  Audit,
  AuditMode,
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
  Severity,
  Target,
} from "../types/api";

export const MAX_PAGE_LIMIT = 200;
/** Предел полной выборки справочных списков (цели и аудиты для выбора), чтобы не делать неограниченных запросов. */
export const MAX_COLLECT_PAGES = 10;

type Sig = AbortSignal | undefined;

const get = async <T>(path: string, signal: Sig, query?: RequestOptions["query"]) =>
  (await request<T>(path, { signal, query })).data;

export const api = {
  health: (signal?: Sig) => get<Health>("/health", signal),
  labProfiles: (signal?: Sig) => get<LabProfile[]>("/v1/lab-profiles", signal),

  targets: (limit: number, offset: number, signal?: Sig) =>
    get<Page<Target>>("/v1/targets", signal, { limit, offset }),
  target: (id: string, signal?: Sig) =>
    get<Target>(`/v1/targets/${encodeURIComponent(id)}`, signal),
  createTarget: (body: { name: string; lab_profile_id: string }) =>
    request<Target>("/v1/targets", { method: "POST", body }),
  updateTarget: (id: string, body: { name?: string; enabled?: boolean }) =>
    request<Target>(`/v1/targets/${encodeURIComponent(id)}`, { method: "PATCH", body }),

  audits: (limit: number, offset: number, signal?: Sig) =>
    get<Page<Audit>>("/v1/audits", signal, { limit, offset }),
  audit: (id: string, signal?: Sig) => get<Audit>(`/v1/audits/${encodeURIComponent(id)}`, signal),
  createAudit: (body: { target_id: string; mode: AuditMode }) =>
    request<Audit>("/v1/audits", { method: "POST", body }),
  startAudit: (id: string): Promise<ApiResponse<Audit>> =>
    request<Audit>(`/v1/audits/${encodeURIComponent(id)}/start`, { method: "POST" }),
  cancelAudit: (id: string): Promise<ApiResponse<Audit>> =>
    request<Audit>(`/v1/audits/${encodeURIComponent(id)}/cancel`, { method: "POST" }),

  auditSummary: (id: string, signal?: Sig) =>
    get<ResultSummary>(`/v1/audits/${encodeURIComponent(id)}/summary`, signal),
  auditEndpoints: (id: string, limit: number, offset: number, signal?: Sig) =>
    get<EndpointResultPage>(`/v1/audits/${encodeURIComponent(id)}/endpoints`, signal, {
      limit,
      offset,
    }),
  auditFindings: (
    id: string,
    q: { limit: number; offset: number; severity: Severity[]; confidence: Confidence[] },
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
    q: { limit: number; offset: number; group: DiffGroup[]; changed?: boolean },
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
