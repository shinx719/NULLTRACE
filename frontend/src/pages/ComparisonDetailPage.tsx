import { ArrowRight, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useLocation, useParams } from "react-router";
import { api } from "../api/endpoints";
import {
  ClassChip,
  ConfidenceBadge,
  GroupBadge,
  MethodChip,
  ModeBadge,
  SeverityBadge,
} from "../components/Badges";
import { CompareBars, SetOverlap, SeverityCompare } from "../components/charts/Charts";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { InterpretationNotice } from "../components/InterpretationNotice";
import { PageHeader, Panel, StatTile } from "../components/Layout";
import { ReportActions } from "../components/ReportActions";
import { Pagination, Tabs, ToggleGroup } from "../components/Pagination";
import { useApiQuery } from "../hooks/useApiQuery";
import { useSearchState } from "../hooks/useSearchState";
import { t } from "../i18n";
import {
  SEVERITIES,
  type AuditRef,
  type Comparison,
  type DiffGroup,
  type EndpointDiff,
  type EndpointSide,
  type FindingDiff,
  type FindingSide,
  type SetMetrics,
  type Variant,
} from "../types/api";
import {
  formatCwe,
  formatInt,
  formatRatio,
  formatRelativeChange,
  formatStatuses,
  shortId,
} from "../utils/format";

const PAGE = 25;
const TABS = ["findings", "endpoints", "service"] as const;
const VIEWS = ["all", "BASELINE_ONLY", "CANDIDATE_ONLY", "COMMON", "changed"] as const;
type View = (typeof VIEWS)[number];

/** Фильтр представления → параметры API (group, changed). */
function viewQuery(view: View): { group: DiffGroup[]; changed?: boolean } {
  if (view === "all") return { group: [] };
  if (view === "changed") return { group: ["COMMON"], changed: true };
  return { group: [view] };
}

export function ComparisonDetailPage() {
  const { comparisonId = "" } = useParams();
  const location = useLocation();
  const existing = (location.state as { existing?: boolean } | null)?.existing === true;
  const cmp = useApiQuery(`comparison:${comparisonId}`, (s) => api.comparison(comparisonId, s));

  if (cmp.loading) return <Loading />;
  if (!cmp.data)
    return cmp.error ? <ErrorBox error={cmp.error} onRetry={cmp.reload} /> : <Loading />;
  const c = cmp.data;
  return (
    <>
      <PageHeader
        title={`${t.comparisons.title}: ${shortId(c.id)}`}
        subtitle={t.comparisons.direction}
      />
      {existing && <Callout testId="comparison-existing">{t.comparisons.existing}</Callout>}
      <InterpretationNotice notice={c.notice} />
      {c.notices.map((n) => (
        <Callout key={n.code} tone="warning" testId="comparison-notice">
          {t.comparisons.notices[n.code] ?? t.req027.unknownNotice}{" "}
          <span className="mono text-xs text-amber-200/70">{n.code}</span>
        </Callout>
      ))}
      <Panel testId="comparison-header">
        <div className="grid items-center gap-4 lg:grid-cols-[1fr_auto_1fr]">
          <AuditRefCard role={t.comparisons.baseline} audit={c.baseline} />
          <ArrowRight className="mx-auto size-6 text-cyan-400" aria-hidden />
          <AuditRefCard role={t.comparisons.candidate} audit={c.candidate} />
        </div>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2 xl:grid-cols-4">
          <Def
            label={t.comparisons.algorithm}
            value={<span className="mono">{c.algorithm_version}</span>}
          />
          <Def
            label={t.audits.normalization}
            value={
              <Versions
                a={c.baseline.normalization_version}
                b={c.candidate.normalization_version}
              />
            }
          />
          <Def
            label={t.audits.engine}
            value={<Versions a={c.baseline.engine_version} b={c.candidate.engine_version} />}
          />
          <Def
            label={t.audits.scenario}
            value={<Versions a={c.baseline.scenario_version} b={c.candidate.scenario_version} />}
          />
        </dl>
      </Panel>
      <Panel title={t.reports.actions} testId="comparison-report">
        <ReportActions kind="comparison" id={c.id} />
      </Panel>
      <Metrics c={c} />
      <Details comparisonId={c.id} serviceCount={c.service_endpoints} />
    </>
  );
}

function Versions({ a, b }: { a: string | null; b: string | null }) {
  return a === b ? (
    <span className="mono break-all">{a ?? t.common.none}</span>
  ) : (
    <span className="mono break-all">
      {a ?? t.common.none} → {b ?? t.common.none}
    </span>
  );
}

function AuditRefCard({ role, audit }: { role: string; audit: AuditRef }) {
  return (
    <div className="rounded-md border border-ink-700 bg-ink-850 px-4 py-3">
      <p className="text-xs font-semibold tracking-wide text-slate-400 uppercase">{role}</p>
      <div className="mt-1 flex items-center gap-2">
        <ModeBadge mode={audit.mode} />
        <Link className="link mono" to={`/audits/${audit.id}`}>
          {shortId(audit.id)}
        </Link>
      </div>
      {audit.session_state && (
        <p className="mt-1 text-xs text-slate-400">
          {t.audits.session}: {t.enums.sessionState[audit.session_state]}
        </p>
      )}
    </div>
  );
}

function SetBlock({ title, m, testId }: { title: string; m: SetMetrics; testId: string }) {
  return (
    <div className="space-y-3 rounded-md border border-ink-700 bg-ink-850 p-4" data-testid={testId}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-semibold text-white">{title}</h3>
        <span className="text-sm text-slate-400 tabular-nums">
          {t.comparisons.baseline} {formatInt(m.baseline_count)} → {t.comparisons.candidate}{" "}
          {formatInt(m.candidate_count)}
        </span>
      </div>
      <SetOverlap metrics={m} testId={`${testId}-overlap`} />
      <dl className="grid grid-cols-2 gap-3 text-sm">
        <div>
          <dt className="text-slate-400">{t.comparisons.jaccard}</dt>
          <dd className="text-xl font-semibold tabular-nums" data-testid={`${testId}-jaccard`}>
            {formatRatio(m.jaccard_similarity)}
          </dd>
        </div>
        <div>
          <dt className="text-slate-400">{t.comparisons.relativeChange}</dt>
          <dd className="text-xl font-semibold tabular-nums" data-testid={`${testId}-relative`}>
            {formatRelativeChange(m.relative_change)}
          </dd>
        </div>
      </dl>
    </div>
  );
}

function Metrics({ c }: { c: Comparison }) {
  const e = c.endpoints;
  const f = c.findings;
  return (
    <>
      <Panel title={t.comparisons.sectionChanges} testId="comparison-metrics">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          <StatTile
            label={t.comparisons.candidateOnly}
            value={formatInt(f.findings.candidate_only_count)}
            hint={t.comparisons.findings}
            testId="m-findings-candidate-only"
          />
          <StatTile
            label={t.comparisons.baselineOnly}
            value={formatInt(f.findings.baseline_only_count)}
            hint={t.comparisons.findings}
            testId="m-findings-baseline-only"
          />
          <StatTile
            label={t.comparisons.common}
            value={formatInt(f.findings.common_count)}
            hint={t.comparisons.findings}
            testId="m-findings-common"
          />
          <StatTile
            label={t.comparisons.commonChanged}
            value={formatInt(f.common_changed)}
            testId="m-common-changed"
          />
          <StatTile
            label={t.comparisons.uniqueEndpoints}
            value={`${formatInt(e.unique.baseline_count)} → ${formatInt(e.unique.candidate_count)}`}
            testId="m-endpoints"
          />
          <StatTile
            label={t.comparisons.successEndpoints}
            value={`${formatInt(e.success.baseline_count)} → ${formatInt(e.success.candidate_count)}`}
            testId="m-success"
          />
          <StatTile
            label={t.comparisons.observations}
            value={`${formatInt(e.baseline_observations)} → ${formatInt(e.candidate_observations)}`}
            testId="m-observations"
          />
          <StatTile
            label={t.comparisons.commonStatusesChanged}
            value={formatInt(e.common_statuses_changed)}
            testId="m-statuses-changed"
          />
        </div>
        <div className="grid gap-4 xl:grid-cols-2">
          <SetBlock title={t.comparisons.uniqueEndpoints} m={e.unique} testId="set-endpoints" />
          <SetBlock title={t.comparisons.findings} m={f.findings} testId="set-findings" />
        </div>
        <p className="text-xs text-slate-400">
          {t.comparisons.jaccardHelp} {t.comparisons.relativeChangeHelp}
        </p>
      </Panel>
      <div className="grid gap-6 xl:grid-cols-2">
        <Panel title={`${t.comparisons.baseline} / ${t.comparisons.candidate}`}>
          <CompareBars
            testId="compare-bars"
            rows={[
              {
                label: t.comparisons.uniqueEndpoints,
                baseline: e.unique.baseline_count,
                candidate: e.unique.candidate_count,
              },
              {
                label: t.comparisons.successEndpoints,
                baseline: e.success.baseline_count,
                candidate: e.success.candidate_count,
              },
              {
                label: t.comparisons.deniedEndpoints,
                baseline: e.access_denied.baseline_count,
                candidate: e.access_denied.candidate_count,
              },
              {
                label: t.comparisons.observations,
                baseline: e.baseline_observations,
                candidate: e.candidate_observations,
              },
              {
                label: t.comparisons.findings,
                baseline: f.findings.baseline_count,
                candidate: f.findings.candidate_count,
              },
              {
                label: t.comparisons.uniqueRules,
                baseline: f.unique_rules.baseline_count,
                candidate: f.unique_rules.candidate_count,
              },
            ]}
          />
        </Panel>
        <Panel title={t.comparisons.sectionSeverity}>
          <SeverityCompare buckets={f.by_severity} />
        </Panel>
      </div>
      <Panel title={t.comparisons.sectionSeverityTable} testId="severity-table">
        <div className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th>{t.comparisons.severityTable.severity}</th>
                <th className="text-right">{t.comparisons.severityTable.baseline}</th>
                <th className="text-right">{t.comparisons.severityTable.candidate}</th>
                <th className="text-right">{t.comparisons.severityTable.baselineOnly}</th>
                <th className="text-right">{t.comparisons.severityTable.candidateOnly}</th>
                <th className="text-right">{t.comparisons.severityTable.commonUnchanged}</th>
                <th className="text-right">{t.comparisons.severityTable.changedFrom}</th>
                <th className="text-right">{t.comparisons.severityTable.changedTo}</th>
                <th className="text-right">{t.comparisons.severityTable.relativeChange}</th>
              </tr>
            </thead>
            <tbody className="tabular-nums">
              {f.by_severity.map((b) => (
                <tr key={b.severity} data-testid="severity-row" data-severity={b.severity}>
                  <td>
                    <SeverityBadge value={b.severity} />
                  </td>
                  <td className="text-right">{formatInt(b.baseline)}</td>
                  <td className="text-right">{formatInt(b.candidate)}</td>
                  <td className="text-right">{formatInt(b.baseline_only)}</td>
                  <td className="text-right">{formatInt(b.candidate_only)}</td>
                  <td className="text-right">{formatInt(b.common_unchanged)}</td>
                  <td className="text-right">{formatInt(b.changed_from)}</td>
                  <td className="text-right">{formatInt(b.changed_to)}</td>
                  <td className="text-right whitespace-nowrap" data-testid="severity-relative">
                    {formatRelativeChange(b.relative_change)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <h3 className="text-sm font-semibold text-slate-300">{t.comparisons.severityChanges}</h3>
        {f.severity_changes.length === 0 ? (
          <p className="text-sm text-slate-400">{t.comparisons.noSeverityChanges}</p>
        ) : (
          <ul className="space-y-1 text-sm">
            {f.severity_changes.map((s) => (
              <li key={`${s.from_severity}-${s.to_severity}`} className="flex items-center gap-2">
                <SeverityBadge value={s.from_severity} />{" "}
                <ArrowRight className="size-4" aria-hidden />
                <SeverityBadge value={s.to_severity} />{" "}
                <span className="tabular-nums">× {formatInt(s.count)}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}

function Details({ comparisonId, serviceCount }: { comparisonId: string; serviceCount: number }) {
  const { getOne, getOffset, getAll, update } = useSearchState();
  const tab = getOne("tab", TABS, "findings");
  const view = getOne("view", VIEWS, "all");
  const severity = getAll("severity", SEVERITIES);
  const offset = getOffset();
  const viewOptions = VIEWS.map((v) => ({
    value: v,
    label:
      v === "all"
        ? t.comparisons.filter.all
        : v === "changed"
          ? t.comparisons.filter.changed
          : t.comparisons.filter[v],
  }));
  return (
    <Panel testId="comparison-details">
      <Tabs
        label={t.comparisons.title}
        value={tab}
        onChange={(v) => update({ tab: v, offset: null, severity: null })}
        options={[
          { value: "findings", label: t.comparisons.tabFindings },
          { value: "endpoints", label: t.comparisons.tabEndpoints },
          ...(serviceCount > 0 ? [{ value: "service" as const, label: t.results.tabService }] : []),
        ]}
      />
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <div
          role="radiogroup"
          aria-label={t.comparisons.group}
          className="flex flex-wrap gap-1"
          data-testid="view-filter"
        >
          {viewOptions.map((o) => (
            <button
              key={o.value}
              type="button"
              role="radio"
              aria-checked={o.value === view}
              className={`rounded-md border px-3 py-1.5 text-sm ${
                o.value === view
                  ? "border-cyan-400 bg-cyan-500/15 text-cyan-100"
                  : "border-ink-600 text-slate-300 hover:border-slate-400"
              }`}
              onClick={() => update({ view: o.value === "all" ? null : o.value, offset: null })}
            >
              {o.label}
            </button>
          ))}
        </div>
        {tab === "findings" && (
          <ToggleGroup
            label={t.results.filterSeverity}
            values={SEVERITIES}
            selected={severity}
            render={(v) => <SeverityBadge value={v} />}
            onChange={(next) => update({ severity: next, offset: null })}
          />
        )}
      </div>
      {tab === "findings" && severity.length > 0 && (
        <p className="text-xs text-slate-400">{t.comparisons.severityFilterHelp}</p>
      )}
      {tab === "endpoints" ? (
        <EndpointDiffs
          id={comparisonId}
          view={view}
          offset={offset}
          onOffset={(o) => update({ offset: String(o) })}
        />
      ) : tab === "service" ? (
        <div className="space-y-4" data-testid="cmp-service">
          <Callout>{t.results.serviceHelp}</Callout>
          {/* Служебных endpoints и находок заведомо меньше страницы: смещение не нужно. */}
          <EndpointDiffs id={comparisonId} view={view} offset={0} service />
          <FindingDiffs id={comparisonId} view={view} severity={[]} offset={0} service />
        </div>
      ) : (
        <FindingDiffs
          id={comparisonId}
          view={view}
          severity={severity}
          offset={offset}
          onOffset={(o) => update({ offset: String(o) })}
        />
      )}
    </Panel>
  );
}

function EndpointDiffs({
  id,
  view,
  offset,
  onOffset = () => undefined,
  service = false,
}: {
  id: string;
  view: View;
  offset: number;
  onOffset?: (o: number) => void;
  service?: boolean;
}) {
  const q = viewQuery(view);
  const page = useApiQuery(`cmp-endpoints:${id}?v=${view}&o=${offset}&svc=${service}`, (s) =>
    api.comparisonEndpoints(id, { limit: PAGE, offset, ...q, ...(service && { service }) }, s),
  );
  return (
    <div className="space-y-3" data-testid="cmp-endpoints">
      <Callout>{t.results.statusHelp}</Callout>
      {page.loading && <Loading />}
      {page.error && <ErrorBox error={page.error} onRetry={page.reload} />}
      {page.data && page.data.total === 0 && <Empty>{t.comparisons.noItems}</Empty>}
      {page.data && page.data.items.length > 0 && (
        <div className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th>{t.results.method}</th>
                <th>{t.results.path}</th>
                <th>{t.comparisons.group}</th>
                <th>{t.comparisons.statusesBaseline}</th>
                <th>{t.comparisons.statusesCandidate}</th>
                <th>{t.comparisons.appearedStatuses}</th>
                <th>{t.comparisons.disappearedStatuses}</th>
                <th>{t.comparisons.behaviorChanged}</th>
              </tr>
            </thead>
            <tbody>
              {page.data.items.map((d) => (
                <EndpointDiffRow key={`${d.method} ${d.path}`} d={d} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {page.data && (
        <Pagination
          total={page.data.total}
          limit={PAGE}
          offset={offset}
          onChange={onOffset}
          disabled={page.refreshing}
        />
      )}
    </div>
  );
}

function SideStatuses({ side }: { side: EndpointSide | null }) {
  if (side === null) return <span className="text-slate-500">{t.comparisons.notInAudit}</span>;
  return (
    <div className="space-y-1">
      <span className="mono">{formatStatuses(side.statuses)}</span>
      <div className="flex flex-wrap gap-1">
        {side.classes.map((c) => (
          <ClassChip key={c} value={c} />
        ))}
      </div>
    </div>
  );
}

function EndpointDiffRow({ d }: { d: EndpointDiff }) {
  return (
    <tr data-testid="cmp-endpoint-row" data-group={d.group}>
      <td>
        <MethodChip method={d.method} />
      </td>
      <td className="mono break-all">{d.path}</td>
      <td>
        <GroupBadge group={d.group} />
      </td>
      <td>
        <SideStatuses side={d.baseline} />
      </td>
      <td>
        <SideStatuses side={d.candidate} />
      </td>
      <td className="mono">{formatStatuses(d.appeared_statuses)}</td>
      <td className="mono">{formatStatuses(d.disappeared_statuses)}</td>
      <td className={d.statuses_changed ? "text-amber-200" : "text-slate-400"}>
        {d.group === "COMMON"
          ? d.statuses_changed
            ? t.comparisons.behaviorChangedYes
            : t.comparisons.behaviorChangedNo
          : t.common.none}
      </td>
    </tr>
  );
}

function FindingDiffs({
  id,
  view,
  severity,
  offset,
  onOffset = () => undefined,
  service = false,
}: {
  id: string;
  view: View;
  severity: (typeof SEVERITIES)[number][];
  offset: number;
  onOffset?: (o: number) => void;
  service?: boolean;
}) {
  const q = viewQuery(view);
  const page = useApiQuery(
    `cmp-findings:${id}?v=${view}&s=${severity.join(",")}&o=${offset}&svc=${service}`,
    (s) =>
      api.comparisonFindings(
        id,
        { limit: PAGE, offset, severity, ...q, ...(service && { service }) },
        s,
      ),
  );
  return (
    <div className="space-y-3" data-testid="cmp-findings">
      {page.loading && <Loading />}
      {page.error && <ErrorBox error={page.error} onRetry={page.reload} />}
      {page.data && page.data.total === 0 && <Empty>{t.comparisons.noItems}</Empty>}
      {page.data && page.data.items.length > 0 && (
        <ul className="space-y-2">
          {page.data.items.map((d) => (
            <FindingDiffItem key={d.fingerprint} d={d} />
          ))}
        </ul>
      )}
      {page.data && (
        <Pagination
          total={page.data.total}
          limit={PAGE}
          offset={offset}
          onChange={onOffset}
          disabled={page.refreshing}
        />
      )}
    </div>
  );
}

function FindingDiffItem({ d }: { d: FindingDiff }) {
  const ref = d.candidate ?? d.baseline;
  return (
    <li
      className="rounded-md border border-ink-700 bg-ink-850"
      data-testid="cmp-finding-item"
      data-group={d.group}
    >
      <details className="group">
        <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-3">
          <ChevronDown
            className="size-4 text-slate-400 transition-transform group-open:rotate-180"
            aria-hidden
          />
          <GroupBadge group={d.group} />
          <span className="font-medium text-white">{d.title}</span>
          <span className="mono text-slate-400">{d.rule_id}</span>
          <span className="flex items-center gap-1.5 text-sm">
            {d.baseline ? (
              <SeverityBadge value={d.baseline.severity} />
            ) : (
              <span className="text-slate-500">—</span>
            )}
            <ArrowRight className="size-3.5 text-slate-500" aria-hidden />
            {d.candidate ? (
              <SeverityBadge value={d.candidate.severity} />
            ) : (
              <span className="text-slate-500">—</span>
            )}
          </span>
          {d.changed_fields.length > 0 && (
            <span className="chip border-amber-400/60 text-amber-200" data-testid="changed-fields">
              {d.changed_fields.map((x) => t.enums.changedField[x] ?? x).join(", ")}
            </span>
          )}
          {ref && (
            <span className="ml-auto flex items-center gap-2 text-sm text-slate-300">
              <MethodChip method={ref.endpoint.method} />
              <span className="mono break-all">{ref.endpoint.path}</span>
            </span>
          )}
        </summary>
        <div className="space-y-4 border-t border-ink-700 px-4 py-3 text-sm">
          <div className="grid gap-4 lg:grid-cols-2">
            <SideCard title={t.comparisons.baseline} side={d.baseline} />
            <SideCard title={t.comparisons.candidate} side={d.candidate} />
          </div>
          {d.group === "COMMON" && (
            <div className="grid gap-4 lg:grid-cols-2">
              <VariantList
                title={t.comparisons.appearedVariants}
                variants={d.appeared_variants}
                testId="appeared-variants"
              />
              <VariantList
                title={t.comparisons.disappearedVariants}
                variants={d.disappeared_variants}
                testId="disappeared-variants"
              />
            </div>
          )}
          <p className="mono break-all text-xs text-slate-400">
            {t.results.fingerprint}: {d.fingerprint}
          </p>
        </div>
      </details>
    </li>
  );
}

function SideCard({ title, side }: { title: string; side: FindingSide | null }) {
  return (
    <div className="rounded-md border border-ink-700 p-3">
      <p className="mb-2 text-xs font-semibold tracking-wide text-slate-400 uppercase">{title}</p>
      {side === null ? (
        <p className="text-slate-500">{t.comparisons.notInAudit}</p>
      ) : (
        <>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1.5">
            <Def label={t.results.severity} value={<SeverityBadge value={side.severity} />} />
            <Def label={t.results.confidence} value={<ConfidenceBadge value={side.confidence} />} />
            <Def
              label={t.results.cwe}
              value={<span className="mono">{formatCwe(side.cwe_id)}</span>}
            />
            <Def
              label={t.results.observedStatuses}
              value={<span className="mono">{formatStatuses(side.observed_statuses)}</span>}
            />
            <Def label={t.results.occurrences} value={formatInt(side.occurrences)} />
            <Def
              label={t.results.consistency}
              value={side.attributes_consistent ? t.results.consistent : t.results.inconsistent}
            />
          </dl>
          <VariantList title={t.comparisons.variants} variants={side.variants} />
        </>
      )}
    </div>
  );
}

/** Варианты наблюдения в порядке API (код ↑, severity ↓, confidence ↓, CWE ↑, CWE NULL последним). */
export function VariantList({
  title,
  variants,
  testId,
}: {
  title: string;
  variants: Variant[];
  testId?: string;
}) {
  return (
    <div className="mt-2" data-testid={testId}>
      <p className="text-xs text-slate-400">{title}</p>
      {variants.length === 0 ? (
        <p className="text-slate-500">{t.comparisons.noVariantChanges}</p>
      ) : (
        <table className="mt-1 w-full text-left text-xs">
          <thead className="text-slate-500">
            <tr>
              <th className="py-1 pr-2 font-medium">{t.comparisons.status}</th>
              <th className="py-1 pr-2 font-medium">{t.results.severity}</th>
              <th className="py-1 pr-2 font-medium">{t.results.confidence}</th>
              <th className="py-1 font-medium">{t.results.cwe}</th>
            </tr>
          </thead>
          <tbody>
            {variants.map((v, i) => (
              <tr key={i} data-testid="variant-row">
                <td className="mono py-1 pr-2">{v.status_code}</td>
                <td className="py-1 pr-2">
                  <SeverityBadge value={v.severity} />
                </td>
                <td className="py-1 pr-2">
                  <ConfidenceBadge value={v.confidence} />
                </td>
                <td className="mono py-1" data-testid="variant-cwe">
                  {formatCwe(v.cwe_id)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Def({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="text-slate-400">{label}</dt>
      <dd className="mt-0.5">{value}</dd>
    </div>
  );
}
