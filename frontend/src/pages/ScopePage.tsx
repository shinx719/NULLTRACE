import { Check, Plus, ShieldOff } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router";
import { api } from "../api/endpoints";
import { MethodChip } from "../components/Badges";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { PageHeader, Panel } from "../components/Layout";
import { ScopeFields } from "../components/ScopeFields";
import { CreateUnknownNotice, SyncNotice } from "../components/SyncNotice";
import { useApiQuery, type QueryState } from "../hooks/useApiQuery";
import { useMutation } from "../hooks/useMutation";
import { useSyncGuard } from "../hooks/useSyncGuard";
import { t } from "../i18n";
import type { Revision, ScopeStatus, Target, WebStand } from "../types/api";
import { formatDate } from "../utils/format";

const STATUS_STYLE: Record<ScopeStatus, string> = {
  DRAFT: "border-slate-500/60 bg-slate-500/10 text-slate-200",
  APPROVED: "border-emerald-400/60 bg-emerald-400/10 text-emerald-200",
  REVOKED: "border-amber-400/50 bg-amber-400/10 text-amber-200",
};

/** Область веб-цели: ревизии, утверждение и отзыв (T-031). Регистрация цели — не допуск. */
export function ScopePage() {
  const { targetId = "" } = useParams();
  return <Scope key={targetId} targetId={targetId} />;
}

function Scope({ targetId }: { targetId: string }) {
  const target = useApiQuery(`target:${targetId}`, (s) => api.target(targetId, s));
  if (target.loading) return <Loading />;
  if (!target.data)
    return target.error ? <ErrorBox error={target.error} onRetry={target.reload} /> : <Loading />;
  const external = target.data.target_type === "EXTERNAL_SITE";
  const note = external ? t.scope.external : t.scope.notWeb;
  return (
    <>
      <PageHeader
        title={`${t.scope.title}: ${target.data.name}`}
        subtitle={target.data.stand_id ?? (external ? t.targets.typeSite : note)}
        actions={
          !external && (
            <Link className="btn btn-secondary" to={`/audits?target=${targetId}`}>
              {t.targets.newAuditFor}
            </Link>
          )
        }
      />
      {target.data.target_type === "WEB_APPLICATION" ? (
        <WebScope target={target.data} />
      ) : (
        <Callout>{note}</Callout>
      )}
    </>
  );
}

function WebScope({ target }: { target: Target }) {
  const revisions = useApiQuery(`revisions:${target.id}`, (s) => api.revisions(target.id, s));
  const stands = useApiQuery("web-stands", (s) => api.webStands(s));
  const stand = stands.data?.find((x) => x.stand_id === target.stand_id);
  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_28rem]">
      <Panel title={t.scope.revisions} testId="revisions">
        <Callout>{t.scope.hint}</Callout>
        {revisions.loading && <Loading />}
        {revisions.error && <ErrorBox error={revisions.error} onRetry={revisions.reload} />}
        {revisions.data && revisions.data.length === 0 && <Empty>{t.scope.empty}</Empty>}
        <ul className="space-y-3">
          {[...(revisions.data ?? [])]
            .sort((a, b) => b.revision_no - a.revision_no)
            .map((r) => (
              <RevisionCard key={r.id} revision={r} stand={stand} query={revisions} />
            ))}
        </ul>
      </Panel>
      <Panel title={t.scope.create} testId="create-revision">
        {stands.loading && <Loading />}
        {stands.error && <ErrorBox error={stands.error} onRetry={stands.reload} />}
        {stands.data && !stand && <Empty>{t.errors.byCode.UNKNOWN_STAND}</Empty>}
        {stand && <CreateRevision targetId={target.id} stand={stand} query={revisions} />}
      </Panel>
    </div>
  );
}

type RevisionsQuery = QueryState<Revision[]>;

function RevisionCard({
  revision: r,
  stand,
  query,
}: {
  revision: Revision;
  stand: WebStand | undefined;
  query: RevisionsQuery;
}) {
  const guard = useSyncGuard(query);
  const [confirming, setConfirming] = useState(false);
  const [stopped, setStopped] = useState<number | null>(null);
  const action = useMutation(async (kind: "approve" | "revoke") => {
    if (kind === "approve") {
      await api.approveRevision(r.target_id, r.id);
      return null;
    }
    return (await api.revokeRevision(r.target_id, r.id)).data.stop_requested;
  }, r.id);
  const busy = action.pending || guard.syncing;

  const run = async (kind: "approve" | "revoke") => {
    const result = await action.run(kind);
    if (result === null || !result.current) return;
    setConfirming(false);
    if (result.ok) setStopped(result.value);
    // Статус берётся только из backend: до подтверждённого чтения действия заблокированы (H1).
    guard.begin(!result.ok && result.error.ambiguous);
  };

  return (
    <li
      className="space-y-3 rounded-md border border-ink-700 bg-ink-850 p-4"
      data-testid="revision"
      data-status={r.status}
      data-revision-id={r.id}
    >
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-semibold text-white">{t.scope.revision(r.revision_no)}</span>
        <span className={`chip ${STATUS_STYLE[r.status]}`}>{t.enums.scopeStatus[r.status]}</span>
        <div className="ml-auto flex flex-wrap gap-2">
          {r.status === "DRAFT" && (
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void run("approve")}
            >
              <Check className="size-4" aria-hidden />
              {action.pending ? t.common.sending : t.scope.approve}
            </button>
          )}
          {r.status !== "REVOKED" && !confirming && (
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() => setConfirming(true)}
            >
              <ShieldOff className="size-4" aria-hidden />
              {t.scope.revoke}
            </button>
          )}
        </div>
      </div>
      {confirming && r.status !== "REVOKED" && (
        <Callout tone="warning" testId="revoke-confirm">
          <p>{t.scope.revokeWarning}</p>
          <div className="mt-2 flex gap-2">
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() => void run("revoke")}
            >
              {action.pending ? t.common.sending : t.scope.revokeConfirm}
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => setConfirming(false)}>
              {t.common.cancel}
            </button>
          </div>
        </Callout>
      )}
      {stopped !== null && stopped > 0 && (
        <Callout tone="warning">{t.scope.stopRequested(stopped)}</Callout>
      )}
      {action.error && <ErrorBox error={action.error} />}
      <SyncNotice guard={guard} />
      {r.status === "DRAFT" && stand && stand.manifest_digest !== r.manifest_digest && (
        <Callout tone="warning">{t.errors.byCode.MANIFEST_MISMATCH}</Callout>
      )}
      <dl className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-3">
        <Def label={t.scope.declaredAt} value={formatDate(r.declared_at)} />
        <Def label={t.scope.approvedAt} value={formatDate(r.approved_at)} />
        <Def label={t.scope.revokedAt} value={formatDate(r.revoked_at)} />
      </dl>
      <details>
        <summary className="cursor-pointer text-sm text-slate-300">
          {t.scope.routes}: {r.routes.length}
        </summary>
        <ul className="mt-2 space-y-1">
          {r.routes.map((x) => (
            <li key={x.route_id} className="flex items-center gap-2 text-sm">
              <MethodChip method={x.method} />
              <span className="mono break-all">{x.path_template}</span>
            </li>
          ))}
        </ul>
        <p className="mono mt-2 text-xs break-all text-slate-500">{r.id}</p>
        <p className="mono text-xs break-all text-slate-500">{r.manifest_digest}</p>
      </details>
    </li>
  );
}

function Def({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-400">{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

function CreateRevision({
  targetId,
  stand,
  query,
}: {
  targetId: string;
  stand: WebStand;
  query: RevisionsQuery;
}) {
  const guard = useSyncGuard(query);
  const [routes, setRoutes] = useState<string[]>([]);
  const [declared, setDeclared] = useState(false);
  const create = useMutation((ids: string[]) => api.createRevision(targetId, ids), targetId);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (routes.length === 0 || !declared) return;
    const result = await create.run(routes);
    if (result === null || !result.current) return;
    if (result.ok) {
      setRoutes([]);
      setDeclared(false);
      query.reload();
    } else if (result.error.ambiguous) {
      guard.begin(true);
    }
  };

  return (
    <form className="space-y-4" onSubmit={submit}>
      <ScopeFields
        stand={stand}
        selected={routes}
        onSelect={setRoutes}
        declared={declared}
        onDeclare={setDeclared}
      />
      <button
        type="submit"
        className="btn btn-primary"
        disabled={routes.length === 0 || !declared || create.pending || guard.unknownOutcome}
      >
        <Plus className="size-4" aria-hidden />
        {create.pending ? t.common.sending : t.scope.createSubmit}
      </button>
      {create.error && <ErrorBox error={create.error} />}
      <CreateUnknownNotice guard={guard} kind="revision" />
    </form>
  );
}
