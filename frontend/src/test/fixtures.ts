// Синтетические данные тестов (вымышленные идентификаторы; значения метрик заданы как ответы API).
import type { Audit, Comparison, FindingDiff, SetMetrics, Target } from "../types/api";

export const TARGET: Target = {
  id: "11111111-1111-4111-8111-111111111111",
  name: "Учебная цель",
  lab_profile_id: "training-lab-v1",
  enabled: true,
  created_at: "2026-12-03T10:00:00Z",
  target_type: "TRAINING_LAB",
  stand_id: null,
};

export function audit(over: Partial<Audit> = {}): Audit {
  return {
    id: "aaaaaaaa-0000-4000-8000-000000000001",
    target_id: TARGET.id,
    mode: "BLACK_BOX",
    status: "QUEUED",
    created_at: "2026-12-03T10:01:00Z",
    started_at: null,
    finished_at: null,
    engine_version: null,
    scenario_version: null,
    error_code: null,
    session_state: null,
    cancel_requested: false,
    ...over,
  };
}

export function page<T>(items: T[], total = items.length, limit = 25, offset = 0) {
  return { items, total, limit, offset };
}

function set(over: Partial<SetMetrics>): SetMetrics {
  return {
    baseline_count: 0,
    candidate_count: 0,
    baseline_only_count: 0,
    candidate_only_count: 0,
    common_count: 0,
    union_count: 0,
    jaccard_similarity: 1,
    relative_change: 0,
    ...over,
  };
}

export const NOTICE = { code: "ABSENCE_IS_NOT_REMEDIATION", message: "текст API" };

export const COMPARISON: Comparison = {
  id: "cccccccc-0000-4000-8000-000000000001",
  algorithm_version: "nulltrace-diff/1",
  created_at: "2026-12-03T11:00:00Z",
  target_id: TARGET.id,
  baseline: {
    id: "aaaaaaaa-0000-4000-8000-000000000001",
    mode: "BLACK_BOX",
    engine_version: "zap/test",
    scenario_version: "training-lab-v1/scenario-1",
    normalization_version: "nulltrace-norm/1",
    session_state: null,
    scope_revoked: false,
  },
  candidate: {
    id: "aaaaaaaa-0000-4000-8000-000000000002",
    mode: "GRAY_BOX",
    engine_version: "zap/test",
    scenario_version: "training-lab-v1/scenario-1",
    normalization_version: "nulltrace-norm/1",
    session_state: null,
    scope_revoked: false,
  },
  endpoints: {
    unique: set({
      baseline_count: 8,
      candidate_count: 11,
      candidate_only_count: 3,
      common_count: 8,
      union_count: 11,
      jaccard_similarity: 0.727273,
      relative_change: 0.375,
    }),
    success: set({
      baseline_count: 4,
      candidate_count: 9,
      candidate_only_count: 5,
      common_count: 4,
      union_count: 9,
      jaccard_similarity: 0.444444,
      relative_change: 1.25,
    }),
    access_denied: set({
      baseline_count: 4,
      candidate_count: 1,
      baseline_only_count: 3,
      common_count: 1,
      union_count: 4,
      jaccard_similarity: 0.25,
      relative_change: -0.75,
    }),
    baseline_observations: 8,
    candidate_observations: 12,
    common_statuses_changed: 4,
  },
  findings: {
    findings: set({
      baseline_count: 0,
      candidate_count: 3,
      candidate_only_count: 3,
      union_count: 3,
      jaccard_similarity: 0,
      relative_change: null,
    }),
    by_severity: [
      {
        severity: "HIGH",
        baseline: 0,
        candidate: 1,
        baseline_only: 0,
        candidate_only: 1,
        common_unchanged: 0,
        changed_from: 0,
        changed_to: 0,
        relative_change: null,
      },
      {
        severity: "MEDIUM",
        baseline: 0,
        candidate: 2,
        baseline_only: 0,
        candidate_only: 2,
        common_unchanged: 0,
        changed_from: 0,
        changed_to: 0,
        relative_change: null,
      },
      {
        severity: "LOW",
        baseline: 0,
        candidate: 0,
        baseline_only: 0,
        candidate_only: 0,
        common_unchanged: 0,
        changed_from: 0,
        changed_to: 0,
        relative_change: 0,
      },
      {
        severity: "INFO",
        baseline: 0,
        candidate: 0,
        baseline_only: 0,
        candidate_only: 0,
        common_unchanged: 0,
        changed_from: 0,
        changed_to: 0,
        relative_change: 0,
      },
      {
        severity: "UNKNOWN",
        baseline: 0,
        candidate: 0,
        baseline_only: 0,
        candidate_only: 0,
        common_unchanged: 0,
        changed_from: 0,
        changed_to: 0,
        relative_change: 0,
      },
    ],
    severity_changes: [],
    common_changed: 1,
    unique_rules: set({
      baseline_count: 0,
      candidate_count: 2,
      candidate_only_count: 2,
      union_count: 2,
      jaccard_similarity: 0,
      relative_change: null,
    }),
  },
  notice: NOTICE,
  notices: [],
  service_endpoints: 0,
  service_findings: 0,
};

/** Общая находка: в candidate появились варианты с числовым CWE и CWE NULL на одном коде (F1/G1). */
export const FINDING_DIFF: FindingDiff = {
  fingerprint: "zap:v1:" + "0".repeat(64),
  engine: "zap",
  rule_id: "10038-1",
  title: "Content Security Policy (CSP) Header Not Set",
  group: "COMMON",
  baseline: {
    severity: "MEDIUM",
    confidence: "HIGH",
    cwe_id: 693,
    endpoint: { method: "GET", path: "/account", status_code: 401 },
    observed_statuses: [401],
    occurrences: 1,
    attributes_consistent: true,
    variants: [{ status_code: 401, severity: "MEDIUM", confidence: "HIGH", cwe_id: 693 }],
  },
  candidate: {
    severity: "MEDIUM",
    confidence: "HIGH",
    cwe_id: 693,
    endpoint: { method: "GET", path: "/account", status_code: 200 },
    observed_statuses: [200],
    occurrences: 2,
    attributes_consistent: false,
    variants: [
      { status_code: 200, severity: "MEDIUM", confidence: "HIGH", cwe_id: 693 },
      { status_code: 200, severity: "MEDIUM", confidence: "HIGH", cwe_id: null },
    ],
  },
  changed_fields: ["observed_statuses", "occurrences", "attributes_consistent", "variants"],
  appeared_variants: [
    { status_code: 200, severity: "MEDIUM", confidence: "HIGH", cwe_id: 693 },
    { status_code: 200, severity: "MEDIUM", confidence: "HIGH", cwe_id: null },
  ],
  disappeared_variants: [{ status_code: 401, severity: "MEDIUM", confidence: "HIGH", cwe_id: 693 }],
};
