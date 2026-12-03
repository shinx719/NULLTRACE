import { GitCompareArrows, Plus, Target as TargetIcon } from "lucide-react";
import { Link } from "react-router";
import { api } from "../api/endpoints";
import { ErrorBox, Empty, Loading } from "../components/Feedback";
import { InterpretationNotice } from "../components/InterpretationNotice";
import { BackendStatus, PageHeader, Panel, StatTile } from "../components/Layout";
import { useApiQuery } from "../hooks/useApiQuery";
import { useTargets } from "../hooks/useReference";
import { t } from "../i18n";
import { formatInt, formatRatio, formatRelativeChange, shortId } from "../utils/format";
import { AuditTable } from "./AuditsPage";
import { ComparisonTable } from "./ComparisonsPage";

const RECENT = 5;
/** Поиск последнего завершённого аудита — только среди этой первой страницы (подпись в UI). */
const SCAN = 50;

export function OverviewPage() {
  const targets = useTargets();
  // Итоги — поле total ответов API (глобальные значения, а не размер страницы).
  const audits = useApiQuery("overview-audits", (s) => api.audits(SCAN, 0, s));
  const comparisons = useApiQuery("overview-comparisons", (s) =>
    api.comparisons({ limit: RECENT, offset: 0 }, s),
  );
  const latestCompleted = audits.data?.items.find((a) => a.status === "COMPLETED");
  const summary = useApiQuery(latestCompleted ? `summary:${latestCompleted.id}` : null, (s) =>
    api.auditSummary(latestCompleted?.id ?? "", s),
  );
  const latestComparison = comparisons.data?.items[0];
  const cmp = useApiQuery(latestComparison ? `comparison:${latestComparison.id}` : null, (s) =>
    api.comparison(latestComparison?.id ?? "", s),
  );

  return (
    <>
      <PageHeader
        title={t.overview.title}
        subtitle={t.overview.subtitle}
        actions={
          <>
            <Link className="btn btn-secondary" to="/targets">
              <TargetIcon className="size-4" aria-hidden />
              {t.overview.goTargets}
            </Link>
            <Link className="btn btn-primary" to="/audits">
              <Plus className="size-4" aria-hidden />
              {t.overview.newAudit}
            </Link>
            <Link className="btn btn-secondary" to="/comparisons">
              <GitCompareArrows className="size-4" aria-hidden />
              {t.overview.newComparison}
            </Link>
          </>
        }
      />
      <Panel title={t.overview.totals} actions={<BackendStatus />}>
        <div className="grid gap-3 sm:grid-cols-3">
          <StatTile
            label={t.overview.targetsTotal}
            value={targets.data ? formatInt(targets.data.total) : "…"}
            testId="total-targets"
          />
          <StatTile
            label={t.overview.auditsTotal}
            value={audits.data ? formatInt(audits.data.total) : "…"}
            testId="total-audits"
          />
          <StatTile
            label={t.overview.comparisonsTotal}
            value={comparisons.data ? formatInt(comparisons.data.total) : "…"}
            testId="total-comparisons"
          />
        </div>
        {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
      </Panel>
      <div className="grid gap-6 2xl:grid-cols-2">
        <Panel
          title={t.overview.latestCompleted}
          actions={
            latestCompleted && (
              <span className="text-xs text-slate-400">
                {t.overview.latestCompletedScope(SCAN)}
              </span>
            )
          }
          testId="overview-latest-audit"
        >
          {audits.loading && <Loading />}
          {audits.data && !latestCompleted && (
            <Empty>{audits.data.total === 0 ? t.overview.noAudits : t.overview.noCompleted}</Empty>
          )}
          {summary.error && <ErrorBox error={summary.error} onRetry={summary.reload} />}
          {latestCompleted && summary.data && (
            <>
              <p className="text-sm text-slate-300">
                <Link className="link mono" to={`/audits/${latestCompleted.id}`}>
                  {shortId(latestCompleted.id)}
                </Link>{" "}
                · {t.enums.mode[latestCompleted.mode]} ·{" "}
                {targets.byId.get(latestCompleted.target_id)?.name ?? ""}
              </p>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <StatTile
                  label={t.results.httpObservations}
                  value={formatInt(summary.data.http_observations)}
                />
                <StatTile
                  label={t.results.uniqueEndpoints}
                  value={formatInt(summary.data.unique_endpoints)}
                />
                <StatTile
                  label={t.results.successEndpoints}
                  value={formatInt(summary.data.unique_endpoints_by_class.SUCCESS ?? 0)}
                />
                <StatTile label={t.results.findings} value={formatInt(summary.data.findings)} />
              </div>
            </>
          )}
        </Panel>
        <Panel title={t.overview.latestComparison} testId="overview-latest-comparison">
          {comparisons.loading && <Loading />}
          {comparisons.data && !latestComparison && <Empty>{t.overview.noComparisons}</Empty>}
          {cmp.error && <ErrorBox error={cmp.error} onRetry={cmp.reload} />}
          {cmp.data && (
            <>
              <p className="text-sm text-slate-300">
                <Link className="link mono" to={`/comparisons/${cmp.data.id}`}>
                  {shortId(cmp.data.id)}
                </Link>{" "}
                · {t.enums.mode[cmp.data.baseline.mode]} → {t.enums.mode[cmp.data.candidate.mode]}
              </p>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                <StatTile
                  label={t.comparisons.candidateOnly}
                  value={formatInt(cmp.data.findings.findings.candidate_only_count)}
                  hint={t.comparisons.findings}
                />
                <StatTile
                  label={t.comparisons.baselineOnly}
                  value={formatInt(cmp.data.findings.findings.baseline_only_count)}
                  hint={t.comparisons.findings}
                />
                <StatTile
                  label={t.comparisons.jaccard}
                  value={formatRatio(cmp.data.findings.findings.jaccard_similarity)}
                  hint={t.comparisons.findings}
                />
                <StatTile
                  label={t.comparisons.relativeChange}
                  value={formatRelativeChange(cmp.data.findings.findings.relative_change)}
                  hint={t.comparisons.findings}
                />
              </div>
              <InterpretationNotice notice={cmp.data.notice} compact />
            </>
          )}
        </Panel>
      </div>
      <Panel
        title={t.overview.recentAudits}
        actions={
          <Link className="link text-sm" to="/audits">
            {t.overview.allAudits}
          </Link>
        }
      >
        {audits.loading && <Loading />}
        {audits.error && <ErrorBox error={audits.error} onRetry={audits.reload} />}
        {audits.data && audits.data.total === 0 && <Empty>{t.overview.noAudits}</Empty>}
        {audits.data && audits.data.items.length > 0 && (
          <AuditTable audits={audits.data.items.slice(0, RECENT)} targets={targets.byId} />
        )}
      </Panel>
      <Panel
        title={t.overview.recentComparisons}
        actions={
          <Link className="link text-sm" to="/comparisons">
            {t.overview.allComparisons}
          </Link>
        }
      >
        {comparisons.loading && <Loading />}
        {comparisons.error && <ErrorBox error={comparisons.error} onRetry={comparisons.reload} />}
        {comparisons.data && comparisons.data.total === 0 && (
          <Empty>{t.overview.noComparisons}</Empty>
        )}
        {comparisons.data && comparisons.data.items.length > 0 && (
          <ComparisonTable items={comparisons.data.items} targets={targets.byId} />
        )}
      </Panel>
    </>
  );
}
