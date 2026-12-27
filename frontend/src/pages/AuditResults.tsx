import type { ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { api, MAX_PAGE_LIMIT } from "../api/endpoints";
import { ClassChip, ConfidenceBadge, MethodChip, SeverityBadge } from "../components/Badges";
import { SEVERITY_FILL } from "../components/severity";
import { DistributionBars } from "../components/charts/Charts";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { Panel, StatTile } from "../components/Layout";
import { Pagination, Tabs, ToggleGroup } from "../components/Pagination";
import { useApiQuery } from "../hooks/useApiQuery";
import { useSearchState } from "../hooks/useSearchState";
import { t } from "../i18n";
import {
  CONFIDENCES,
  RESPONSE_CLASSES,
  SEVERITIES,
  type EndpointResult,
  type Finding,
} from "../types/api";
import { formatCwe, formatInt, formatStatuses } from "../utils/format";

const PAGE = 25;
const TABS = ["endpoints", "findings", "service"] as const;

export function AuditResults({ auditId }: { auditId: string }) {
  const summary = useApiQuery(`summary:${auditId}`, (s) => api.auditSummary(auditId, s));
  const { getOne, update } = useSearchState();
  const tab = getOne("tab", TABS, "findings");

  if (summary.loading) return <Loading />;
  if (!summary.data)
    return summary.error ? <ErrorBox error={summary.error} onRetry={summary.reload} /> : null;
  const s = summary.data;
  return (
    <>
      {s.normalization_version === null && (
        <Callout tone="warning" testId="pre-t016">
          {t.audits.preT016}
        </Callout>
      )}
      <Panel title={t.results.title} testId="audit-summary">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <StatTile
            label={t.results.httpObservations}
            value={formatInt(s.http_observations)}
            testId="sum-observations"
          />
          <StatTile
            label={t.results.uniqueEndpoints}
            value={formatInt(s.unique_endpoints)}
            testId="sum-endpoints"
          />
          <StatTile
            label={t.results.successEndpoints}
            value={formatInt(s.unique_endpoints_by_class.SUCCESS ?? 0)}
            testId="sum-success"
          />
          <StatTile
            label={t.results.findings}
            value={formatInt(s.findings)}
            testId="sum-findings"
          />
          <StatTile
            label={t.results.uniqueRules}
            value={formatInt(s.unique_rules)}
            testId="sum-rules"
          />
        </div>
        <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
          <div>
            <dt className="text-slate-400">{t.audits.engine}</dt>
            <dd className="mono break-all">{s.engine_version ?? t.common.none}</dd>
          </div>
          <div>
            <dt className="text-slate-400">{t.audits.scenario}</dt>
            <dd className="mono break-all">{s.scenario_version ?? t.common.none}</dd>
          </div>
          <div>
            <dt className="text-slate-400">{t.audits.normalization}</dt>
            <dd className="mono break-all">{s.normalization_version ?? t.common.none}</dd>
          </div>
        </dl>
        <div className="grid gap-6 lg:grid-cols-3">
          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-300">{t.results.bySeverity}</h3>
            <DistributionBars
              keys={SEVERITIES}
              counts={s.findings_by_severity}
              label={(k) => t.enums.severity[k]}
              render={(k) => <SeverityBadge value={k} />}
              fill={(k) => SEVERITY_FILL[k]}
              testId="dist-severity"
            />
          </div>
          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-300">{t.results.byConfidence}</h3>
            <DistributionBars
              keys={CONFIDENCES}
              counts={s.findings_by_confidence}
              label={(k) => t.enums.confidence[k]}
              testId="dist-confidence"
            />
          </div>
          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-300">
              {t.results.endpointsByClass}
            </h3>
            <DistributionBars
              keys={RESPONSE_CLASSES}
              counts={s.unique_endpoints_by_class}
              label={(k) => t.enums.responseClass[k]}
              fill={() => "fill-slate-400"}
              testId="dist-class"
            />
          </div>
        </div>
      </Panel>
      <Panel>
        <Tabs
          label={t.results.title}
          value={tab}
          onChange={(v) => update({ tab: v })}
          options={[
            { value: "findings", label: t.results.tabFindings, count: s.findings },
            { value: "endpoints", label: t.results.tabEndpoints, count: s.unique_endpoints },
            ...(s.service_endpoints > 0
              ? [
                  {
                    value: "service" as const,
                    label: t.results.tabService,
                    count: s.service_endpoints,
                  },
                ]
              : []),
          ]}
        />
        {tab === "endpoints" ? (
          <EndpointsTab auditId={auditId} />
        ) : tab === "service" ? (
          <ServiceTab auditId={auditId} />
        ) : (
          <FindingsTab auditId={auditId} />
        )}
      </Panel>
    </>
  );
}

function EndpointsTab({ auditId }: { auditId: string }) {
  const { getOffset, update } = useSearchState();
  const offset = getOffset("eoff");
  const page = useApiQuery(`endpoints:${auditId}?o=${offset}`, (s) =>
    api.auditEndpoints(auditId, { limit: PAGE, offset }, s),
  );
  return (
    <div className="space-y-3" data-testid="audit-endpoints">
      <Callout>{t.results.statusHelp}</Callout>
      {page.loading && <Loading />}
      {page.error && <ErrorBox error={page.error} onRetry={page.reload} />}
      {page.data && page.data.total === 0 && <Empty>{t.results.noEndpoints}</Empty>}
      {page.data && page.data.items.length > 0 && <EndpointTable items={page.data.items} />}
      {page.data && (
        <Pagination
          total={page.data.total}
          limit={PAGE}
          offset={offset}
          onChange={(o) => update({ eoff: String(o) })}
          disabled={page.refreshing}
        />
      )}
    </div>
  );
}

function EndpointTable({ items }: { items: EndpointResult[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th>{t.results.method}</th>
            <th>{t.results.path}</th>
            <th>{t.results.statuses}</th>
            <th>{t.results.classes}</th>
            <th>{t.results.flags}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((e) => (
            <EndpointRow key={`${e.method} ${e.path}`} e={e} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Служебные действия GRAY_BOX: шагов не больше восьми, поэтому без постраничного вывода. */
function ServiceTab({ auditId }: { auditId: string }) {
  const q = { limit: MAX_PAGE_LIMIT, offset: 0, service: true };
  const endpoints = useApiQuery(`service-endpoints:${auditId}`, (s) =>
    api.auditEndpoints(auditId, q, s),
  );
  const findings = useApiQuery(`service-findings:${auditId}`, (s) =>
    api.auditFindings(auditId, { ...q, severity: [], confidence: [] }, s),
  );
  return (
    <div className="space-y-3" data-testid="audit-service">
      <Callout>{t.results.serviceHelp}</Callout>
      {(endpoints.loading || findings.loading) && <Loading />}
      {endpoints.error && <ErrorBox error={endpoints.error} onRetry={endpoints.reload} />}
      {findings.error && <ErrorBox error={findings.error} onRetry={findings.reload} />}
      {endpoints.data && <EndpointTable items={endpoints.data.items} />}
      {findings.data &&
        (findings.data.items.length === 0 ? (
          <Empty>{t.results.serviceNoFindings}</Empty>
        ) : (
          <ul className="space-y-2">
            {findings.data.items.map((f) => (
              <FindingItem key={f.id} f={f} />
            ))}
          </ul>
        ))}
    </div>
  );
}

function EndpointRow({ e }: { e: EndpointResult }) {
  return (
    <tr data-testid="endpoint-row">
      <td>
        <MethodChip method={e.method} />
      </td>
      <td className="mono break-all">{e.path}</td>
      <td className="mono">{formatStatuses(e.statuses)}</td>
      <td>
        <div className="flex flex-wrap gap-1">
          {e.classes.map((c) => (
            <ClassChip key={c} value={c} />
          ))}
        </div>
      </td>
      <td className="text-xs text-slate-300">
        <Flag on={e.success} label={t.results.flag2xx} />
        <Flag on={e.access_denied} label={t.results.flagDenied} />
        <Flag on={e.redirect} label={t.results.flagRedirect} />
      </td>
    </tr>
  );
}

function Flag({ on, label }: { on: boolean; label: string }) {
  return (
    <span className={`mr-2 whitespace-nowrap ${on ? "text-slate-100" : "text-slate-600"}`}>
      {label}: {on ? t.common.yes : t.common.no}
    </span>
  );
}

function FindingsTab({ auditId }: { auditId: string }) {
  const { getOffset, getAll, update } = useSearchState();
  const offset = getOffset("foff");
  const severity = getAll("severity", SEVERITIES);
  const confidence = getAll("confidence", CONFIDENCES);
  const key = `findings:${auditId}?o=${offset}&s=${severity.join(",")}&c=${confidence.join(",")}`;
  const page = useApiQuery(key, (s) =>
    api.auditFindings(auditId, { limit: PAGE, offset, severity, confidence }, s),
  );
  const filtered = severity.length > 0 || confidence.length > 0;
  return (
    <div className="space-y-3" data-testid="audit-findings">
      <Callout>
        <p>{t.results.occurrencesHelp}</p>
        <p>{t.results.passiveHelp}</p>
      </Callout>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
        <ToggleGroup
          label={t.results.filterSeverity}
          values={SEVERITIES}
          selected={severity}
          render={(v) => <SeverityBadge value={v} />}
          onChange={(next) => update({ severity: next, foff: null })}
        />
        <ToggleGroup
          label={t.results.filterConfidence}
          values={CONFIDENCES}
          selected={confidence}
          render={(v) => <ConfidenceBadge value={v} />}
          onChange={(next) => update({ confidence: next, foff: null })}
        />
        {filtered && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => update({ severity: null, confidence: null, foff: null })}
          >
            {t.results.resetFilters}
          </button>
        )}
      </div>
      {page.loading && <Loading />}
      {page.error && <ErrorBox error={page.error} onRetry={page.reload} />}
      {page.data && page.data.total === 0 && (
        <Empty>{filtered ? t.results.noFindingsFiltered : t.results.noFindings}</Empty>
      )}
      {page.data && page.data.items.length > 0 && (
        <ul className="space-y-2">
          {page.data.items.map((f) => (
            <FindingItem key={f.id} f={f} />
          ))}
        </ul>
      )}
      {page.data && (
        <Pagination
          total={page.data.total}
          limit={PAGE}
          offset={offset}
          onChange={(o) => update({ foff: String(o) })}
          disabled={page.refreshing}
        />
      )}
    </div>
  );
}

function FindingItem({ f }: { f: Finding }) {
  return (
    <li className="rounded-md border border-ink-700 bg-ink-850" data-testid="finding-item">
      <details className="group">
        <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1.5 px-4 py-3">
          <ChevronDown
            className="size-4 text-slate-400 transition-transform group-open:rotate-180"
            aria-hidden
          />
          <SeverityBadge value={f.severity} />
          <span className="font-medium text-white">{f.title}</span>
          <span className="mono text-slate-400">{f.rule_id}</span>
          <span className="ml-auto flex flex-wrap items-center gap-2 text-sm text-slate-300">
            <MethodChip method={f.endpoint.method} />
            <span className="mono break-all">{f.endpoint.path}</span>
            <span className="mono text-slate-400">{f.endpoint.status_code}</span>
          </span>
        </summary>
        <div className="space-y-3 border-t border-ink-700 px-4 py-3 text-sm">
          <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-3 xl:grid-cols-6">
            <Def label={t.results.confidence} value={<ConfidenceBadge value={f.confidence} />} />
            <Def
              label={t.results.cwe}
              value={<span className="mono">{formatCwe(f.cwe_id)}</span>}
            />
            <Def
              label={t.results.observedStatuses}
              value={<span className="mono">{formatStatuses(f.observed_statuses)}</span>}
            />
            <Def label={t.results.occurrences} value={formatInt(f.occurrences)} />
            <Def
              label={t.results.consistency}
              value={f.attributes_consistent ? t.results.consistent : t.results.inconsistent}
            />
            <Def label={t.results.engineName} value={<span className="mono">{f.engine}</span>} />
          </dl>
          <div>
            <p className="text-slate-400">{t.results.remediation}</p>
            {/* Текст выводится как обычный текст: ссылки и HTML не активируются. */}
            <p className="mt-1 whitespace-pre-line text-slate-200">{f.remediation}</p>
          </div>
          <div>
            <p className="text-slate-400">{t.results.fingerprint}</p>
            <p className="mono mt-1 break-all text-slate-300">{f.fingerprint}</p>
          </div>
        </div>
      </details>
    </li>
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
