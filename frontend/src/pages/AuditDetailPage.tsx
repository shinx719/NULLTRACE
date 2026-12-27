import { GitCompareArrows, Play, Square } from "lucide-react";
import type { ReactNode } from "react";
import { Link, useParams } from "react-router";
import { api } from "../api/endpoints";
import { ModeBadge, StatusBadge } from "../components/Badges";
import { Callout, ErrorBox, Loading } from "../components/Feedback";
import type { QueryState } from "../hooks/useApiQuery";
import { PageHeader, Panel } from "../components/Layout";
import { ReportActions } from "../components/ReportActions";
import { useApiQuery } from "../hooks/useApiQuery";
import { useMutation } from "../hooks/useMutation";
import { useSyncGuard } from "../hooks/useSyncGuard";
import { SyncNotice } from "../components/SyncNotice";
import { t } from "../i18n";
import type { Audit } from "../types/api";
import { auditCodeText } from "../utils/errors";
import { formatDate, formatDuration, shortId } from "../utils/format";
import { AuditResults } from "./AuditResults";
import { POLL_MS } from "./AuditsPage";

export function AuditDetailPage() {
  const { auditId = "" } = useParams();
  // Отдельный экземпляр на каждый аудит: состояние операций одного аудита не переносится на другой (H2).
  return <AuditDetail key={auditId} auditId={auditId} />;
}

function AuditDetail({ auditId }: { auditId: string }) {
  // Опрос только для RUNNING; прекращается при терминальном статусе.
  const audit = useApiQuery(`audit:${auditId}`, (s) => api.audit(auditId, s), {
    pollMs: (a) => (a.status === "RUNNING" ? POLL_MS : null),
  });
  const target = useApiQuery(audit.data ? `target:${audit.data.target_id}` : null, (s) =>
    api.target(audit.data?.target_id ?? "", s),
  );

  if (audit.loading) return <Loading />;
  if (!audit.data) {
    return audit.error ? <ErrorBox error={audit.error} onRetry={audit.reload} /> : <Loading />;
  }
  const a = audit.data;
  return (
    <>
      <PageHeader
        title={`${t.audits.title}: ${shortId(a.id)}`}
        subtitle={target.data?.name}
        actions={
          a.status === "COMPLETED" ? (
            <Link
              className="btn btn-secondary"
              to={`/comparisons?target=${a.target_id}&candidate=${a.id}`}
            >
              <GitCompareArrows className="size-4" aria-hidden />
              {t.audits.compare}
            </Link>
          ) : undefined
        }
      />
      {audit.error && <ErrorBox error={audit.error} onRetry={audit.reload} />}
      <AuditHeader audit={a} query={audit} />
      {a.status === "COMPLETED" && (
        <Panel title={t.reports.actions} testId="audit-report">
          <ReportActions kind="audit" id={a.id} />
        </Panel>
      )}
      {a.status === "COMPLETED" ? (
        <AuditResults auditId={a.id} />
      ) : (
        (a.status === "FAILED" || a.status === "CANCELLED") && (
          <Callout>{t.audits.resultsOnlyCompleted}</Callout>
        )
      )}
    </>
  );
}

function AuditHeader({ audit, query }: { audit: Audit; query: QueryState<Audit> }) {
  const guard = useSyncGuard(query);
  const action = useMutation(
    (kind: "start" | "cancel") =>
      kind === "start" ? api.startAudit(audit.id) : api.cancelAudit(audit.id),
    audit.id,
  );
  const stopRequested = audit.status === "RUNNING" && audit.cancel_requested === true;
  // Действия запрещены во время запроса и до ответа на чтение, начатое после него: кнопки не
  // разрешают конфликтующую операцию на основании устаревшего статуса (H1).
  const busy = action.pending || guard.syncing;

  const run = async (kind: "start" | "cancel") => {
    const result = await action.run(kind);
    if (result === null || !result.current) return;
    // Ответ 202 на отмену RUNNING — только принятие запроса: статус берётся из backend.
    guard.begin(!result.ok && result.error.ambiguous);
  };

  return (
    <Panel testId="audit-header">
      <div className="flex flex-wrap items-center gap-3">
        <ModeBadge mode={audit.mode} />
        <span data-testid="audit-status" data-status={audit.status}>
          <StatusBadge status={audit.status} stopRequested={stopRequested} />
        </span>
        <div className="ml-auto flex gap-2">
          {audit.status === "QUEUED" && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void run("start")}
            >
              <Play className="size-4" aria-hidden />
              {action.pending ? t.common.sending : t.audits.start}
            </button>
          )}
          {(audit.status === "QUEUED" || (audit.status === "RUNNING" && !stopRequested)) && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() => void run("cancel")}
            >
              <Square className="size-4" aria-hidden />
              {audit.status === "QUEUED" ? t.audits.cancelQueued : t.audits.cancelRunning}
            </button>
          )}
        </div>
      </div>
      {audit.status === "RUNNING" && (
        <div className="space-y-2" data-testid="audit-running">
          <div
            className="h-1.5 overflow-hidden rounded bg-ink-800"
            role="progressbar"
            aria-label={t.enums.status.RUNNING}
            aria-busy="true"
          >
            <div className="nt-indeterminate h-full w-2/5 rounded bg-cyan-400" />
          </div>
          <p className="text-sm text-slate-300">
            {stopRequested ? t.audits.stopRequestedHint : t.audits.running}
          </p>
          <p className="text-xs text-slate-500">{t.audits.autoRefresh}</p>
        </div>
      )}
      {audit.status === "QUEUED" && <p className="text-sm text-slate-400">{t.audits.queuedHint}</p>}
      {action.error && <ErrorBox error={action.error} />}
      <SyncNotice guard={guard} />
      {audit.session_state === "NOT_TERMINATED" && (
        <Callout tone="warning" testId="session-not-terminated">
          {t.audits.sessionNotTerminated}
        </Callout>
      )}
      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2 xl:grid-cols-4">
        <Field label={t.audits.id} value={<span className="mono break-all">{audit.id}</span>} />
        <Field label={t.audits.created} value={formatDate(audit.created_at)} />
        <Field label={t.audits.started} value={formatDate(audit.started_at)} />
        <Field label={t.audits.finished} value={formatDate(audit.finished_at)} />
        <Field
          label={t.audits.duration}
          value={formatDuration(audit.started_at, audit.finished_at)}
        />
        <Field
          label={t.audits.engine}
          value={<span className="mono break-all">{audit.engine_version ?? t.common.none}</span>}
        />
        <Field
          label={t.audits.scenario}
          value={<span className="mono break-all">{audit.scenario_version ?? t.common.none}</span>}
        />
        {audit.session_state && (
          <Field
            label={t.audits.session}
            value={
              <span data-testid="audit-session" data-state={audit.session_state}>
                {t.enums.sessionState[audit.session_state]}
              </span>
            }
          />
        )}
        {audit.error_code && (
          <Field
            label={t.audits.errorCode}
            value={
              <span data-testid="audit-error-code">
                {auditCodeText(audit.error_code)}{" "}
                <span className="mono text-xs text-slate-400">{audit.error_code}</span>
              </span>
            }
          />
        )}
      </dl>
    </Panel>
  );
}

export function Field({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="text-slate-400">{label}</dt>
      <dd className="mt-0.5 text-slate-100">{value}</dd>
    </div>
  );
}
