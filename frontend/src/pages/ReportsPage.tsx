import { useMemo } from "react";
import { api, collectAll } from "../api/endpoints";
import { ModeBadge } from "../components/Badges";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { PageHeader, Panel } from "../components/Layout";
import { ReportActions } from "../components/ReportActions";
import { useApiQuery } from "../hooks/useApiQuery";
import { useTargets } from "../hooks/useReference";
import { useSearchState } from "../hooks/useSearchState";
import { t } from "../i18n";
import type { Audit, ComparisonListItem, Target } from "../types/api";
import { formatDate, shortId } from "../utils/format";

function auditLabel(a: Audit, targets: Map<string, Target>): string {
  const target = targets.get(a.target_id)?.name ?? t.audits.unknownTarget;
  return `${target} · ${t.enums.mode[a.mode]} · ${formatDate(a.finished_at ?? a.created_at)} · ${shortId(a.id)}`;
}

function comparisonLabel(c: ComparisonListItem, targets: Map<string, Target>): string {
  const target = targets.get(c.target_id)?.name ?? t.audits.unknownTarget;
  return `${target} · ${t.enums.mode[c.baseline.mode]} → ${t.enums.mode[c.candidate.mode]} · ${formatDate(c.created_at)} · ${shortId(c.id)}`;
}

/** Раздел «Отчёты»: выбор завершённого аудита или сравнения и экспорт полного отчёта (T-019). */
export function ReportsPage() {
  const { params, update } = useSearchState();
  const targets = useTargets();
  // Списки выбираются целиком (с ограничением): аудиты API не фильтрует, остаются завершённые.
  const audits = useApiQuery("reports:audits", (s) =>
    collectAll((limit, offset, sig) => api.audits(limit, offset, sig), s),
  );
  const comparisons = useApiQuery("reports:comparisons", (s) =>
    collectAll((limit, offset, sig) => api.comparisons({ limit, offset }, sig), s),
  );
  const completed = useMemo(
    () => (audits.data?.items ?? []).filter((a) => a.status === "COMPLETED"),
    [audits.data],
  );
  const auditId = completed.some((a) => a.id === params.get("audit")) ? params.get("audit") : null;
  const items = comparisons.data?.items ?? [];
  const comparisonId = items.some((c) => c.id === params.get("comparison"))
    ? params.get("comparison")
    : null;
  const chosenAudit = completed.find((a) => a.id === auditId);

  return (
    <>
      <PageHeader title={t.reports.title} subtitle={t.reports.subtitle} />
      <Callout>
        {t.reports.full} {t.reports.formats}
      </Callout>
      {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
      <div className="grid gap-6 xl:grid-cols-2">
        <Panel title={t.reports.auditPanel} testId="reports-audit">
          {audits.loading && <Loading />}
          {audits.error && <ErrorBox error={audits.error} onRetry={audits.reload} />}
          {audits.data?.truncated && (
            <Callout tone="warning">
              {t.common.truncated(audits.data.items.length, audits.data.total)}
            </Callout>
          )}
          {audits.data && completed.length === 0 && <Empty>{t.reports.noAudits}</Empty>}
          {completed.length > 0 && (
            <div className="space-y-4">
              <div>
                <label htmlFor="report-audit" className="label">
                  {t.reports.chooseAudit}
                </label>
                <select
                  id="report-audit"
                  className="input"
                  value={auditId ?? ""}
                  onChange={(e) => update({ audit: e.target.value || null })}
                >
                  <option value="">{t.reports.chooseAudit}</option>
                  {completed.map((a) => (
                    <option key={a.id} value={a.id}>
                      {auditLabel(a, targets.byId)}
                    </option>
                  ))}
                </select>
              </div>
              {chosenAudit && (
                <>
                  <p className="flex flex-wrap items-center gap-2 text-sm text-slate-300">
                    <ModeBadge mode={chosenAudit.mode} />
                    <span className="mono break-all">{chosenAudit.id}</span>
                  </p>
                  <ReportActions key={chosenAudit.id} kind="audit" id={chosenAudit.id} />
                </>
              )}
            </div>
          )}
        </Panel>
        <Panel title={t.reports.comparisonPanel} testId="reports-comparison">
          {comparisons.loading && <Loading />}
          {comparisons.error && <ErrorBox error={comparisons.error} onRetry={comparisons.reload} />}
          {comparisons.data?.truncated && (
            <Callout tone="warning">
              {t.common.truncated(comparisons.data.items.length, comparisons.data.total)}
            </Callout>
          )}
          {comparisons.data && items.length === 0 && <Empty>{t.reports.noComparisons}</Empty>}
          {items.length > 0 && (
            <div className="space-y-4">
              <div>
                <label htmlFor="report-comparison" className="label">
                  {t.reports.chooseComparison}
                </label>
                <select
                  id="report-comparison"
                  className="input"
                  value={comparisonId ?? ""}
                  onChange={(e) => update({ comparison: e.target.value || null })}
                >
                  <option value="">{t.reports.chooseComparison}</option>
                  {items.map((c) => (
                    <option key={c.id} value={c.id}>
                      {comparisonLabel(c, targets.byId)}
                    </option>
                  ))}
                </select>
              </div>
              {comparisonId && (
                <>
                  <Callout tone="warning">{t.reports.comparisonNote}</Callout>
                  <ReportActions key={comparisonId} kind="comparison" id={comparisonId} />
                </>
              )}
            </div>
          )}
        </Panel>
      </div>
    </>
  );
}
