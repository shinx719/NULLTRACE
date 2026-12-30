// Типы REST API NULLTRACE v1 (соответствуют схемам OpenAPI backend; см. docs/API.md).
// Значения метрик (Жаккар, relative_change, распределения) вычисляет только backend.

export const AUDIT_MODES = ["BLACK_BOX", "GRAY_BOX"] as const;
export type AuditMode = (typeof AUDIT_MODES)[number];

export const AUDIT_STATUSES = ["QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"] as const;
export type AuditStatus = (typeof AUDIT_STATUSES)[number];
export const TERMINAL_STATUSES: readonly AuditStatus[] = ["COMPLETED", "FAILED", "CANCELLED"];

export const SEVERITIES = ["HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ["CONFIRMED", "HIGH", "MEDIUM", "LOW", "UNKNOWN"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const RESPONSE_CLASSES = ["SUCCESS", "REDIRECT", "ACCESS_DENIED", "OTHER"] as const;
export type ResponseClass = (typeof RESPONSE_CLASSES)[number];

export const DIFF_GROUPS = ["BASELINE_ONLY", "CANDIDATE_ONLY", "COMMON"] as const;
export type DiffGroup = (typeof DIFF_GROUPS)[number];

export type TargetType = "TRAINING_LAB" | "WEB_APPLICATION" | "EXTERNAL_SITE";
export type ScopeStatus = "DRAFT" | "APPROVED" | "REVOKED";
export type SessionState = "NOT_OPENED" | "TERMINATED" | "NOT_TERMINATED";

export type HttpMethod =
  "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "TRACE" | "CONNECT";

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface Health {
  status: "ok";
  service: string;
  version: string;
}

export interface LabProfile {
  id: string;
  name: string;
  description: string;
  scenario_version: string;
  supported_modes: AuditMode[];
  available: boolean;
}

export interface Target {
  id: string;
  name: string;
  /** null — веб-цель (у неё задан `stand_id`). */
  lab_profile_id: string | null;
  enabled: boolean;
  created_at: string;
  target_type: TargetType;
  stand_id: string | null;
}

export interface ScopeRoute {
  route_id: string;
  method: HttpMethod;
  path_template: string;
}

export interface WebStand {
  stand_id: string;
  display_name: string;
  manifest_digest: string;
  routes: ScopeRoute[];
  auth_supported: boolean;
}

export interface Revision {
  id: string;
  target_id: string;
  revision_no: number;
  status: ScopeStatus;
  manifest_digest: string;
  declared_at: string;
  approved_at: string | null;
  revoked_at: string | null;
  routes: ScopeRoute[];
}

export interface AuthProfile {
  id: string;
  target_id: string;
  manifest_digest: string;
  auth_kind: string;
  /** Имя слота на стороне исполнителя; значений секретов в API нет. */
  secret_slot: string;
}

export interface Audit {
  id: string;
  target_id: string;
  mode: AuditMode;
  status: AuditStatus;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  engine_version: string | null;
  scenario_version: string | null;
  error_code: string | null;
  /** Только GRAY_BOX веб-аудита после итога; иначе null. */
  session_state: SessionState | null;
  cancel_requested?: boolean;
}

export interface ResultSummary {
  audit_id: string;
  mode: AuditMode;
  engine_version: string | null;
  scenario_version: string | null;
  normalization_version: string | null;
  http_observations: number;
  unique_endpoints: number;
  observations_by_class: Partial<Record<ResponseClass, number>>;
  unique_endpoints_by_class: Partial<Record<ResponseClass, number>>;
  findings: number;
  findings_by_severity: Partial<Record<Severity, number>>;
  findings_by_confidence: Partial<Record<Confidence, number>>;
  unique_rules: number;
  /** Шаги AUTH_* веб-аудита: в показатели выше не входят. */
  service_endpoints: number;
  service_findings: number;
}

export interface EndpointResult {
  method: HttpMethod;
  path: string;
  statuses: number[];
  classes: ResponseClass[];
  success: boolean;
  redirect: boolean;
  access_denied: boolean;
}

export interface EndpointResultPage extends Page<EndpointResult> {
  http_observations: number;
}

export interface Observation {
  method: HttpMethod;
  path: string;
  status_code: number;
}

export interface Finding {
  id: string;
  engine: string;
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  cwe_id: number | null;
  remediation: string;
  fingerprint: string;
  endpoint: Observation;
  observed_statuses: number[];
  occurrences: number;
  attributes_consistent: boolean;
}

export interface AuditRef {
  id: string;
  mode: AuditMode;
  engine_version: string | null;
  scenario_version: string | null;
  normalization_version: string | null;
  session_state: SessionState | null;
  scope_revoked: boolean;
}

export interface SetMetrics {
  baseline_count: number;
  candidate_count: number;
  baseline_only_count: number;
  candidate_only_count: number;
  common_count: number;
  union_count: number;
  jaccard_similarity: number;
  relative_change: number | null;
}

export interface SeverityBucket {
  severity: Severity;
  baseline: number;
  candidate: number;
  baseline_only: number;
  candidate_only: number;
  common_unchanged: number;
  changed_from: number;
  changed_to: number;
  relative_change: number | null;
}

export interface SeverityChange {
  from_severity: Severity;
  to_severity: Severity;
  count: number;
}

export interface Notice {
  code: string;
  message: string;
}

export interface ComparisonListItem {
  id: string;
  algorithm_version: string;
  created_at: string;
  target_id: string;
  baseline: AuditRef;
  candidate: AuditRef;
}

export interface Comparison extends ComparisonListItem {
  endpoints: {
    unique: SetMetrics;
    success: SetMetrics;
    access_denied: SetMetrics;
    baseline_observations: number;
    candidate_observations: number;
    common_statuses_changed: number;
  };
  findings: {
    findings: SetMetrics;
    by_severity: SeverityBucket[];
    severity_changes: SeverityChange[];
    common_changed: number;
    unique_rules: SetMetrics;
  };
  notice: Notice;
  notices: Notice[];
  service_endpoints: number;
  service_findings: number;
}

export interface EndpointSide {
  statuses: number[];
  classes: ResponseClass[];
  success: boolean;
  access_denied: boolean;
}

export interface EndpointDiff {
  method: HttpMethod;
  path: string;
  group: DiffGroup;
  baseline: EndpointSide | null;
  candidate: EndpointSide | null;
  appeared_statuses: number[];
  disappeared_statuses: number[];
  statuses_changed: boolean;
}

export interface Variant {
  status_code: number;
  severity: Severity;
  confidence: Confidence;
  cwe_id: number | null;
}

export interface FindingSide {
  severity: Severity;
  confidence: Confidence;
  cwe_id: number | null;
  endpoint: Observation;
  observed_statuses: number[];
  occurrences: number;
  attributes_consistent: boolean;
  variants: Variant[];
}

export interface FindingDiff {
  fingerprint: string;
  engine: string;
  rule_id: string;
  title: string;
  group: DiffGroup;
  baseline: FindingSide | null;
  candidate: FindingSide | null;
  changed_fields: string[];
  appeared_variants: Variant[];
  disappeared_variants: Variant[];
}

export interface DiffPage<T> extends Page<T> {
  notice: Notice;
}
