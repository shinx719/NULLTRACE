import { ArrowLeftRight, GitCompareArrows } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { api, collectAll } from "../api/endpoints";
import { ModeBadge } from "../components/Badges";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { PageHeader, Panel } from "../components/Layout";
import { Pagination } from "../components/Pagination";
import { useApiQuery, type QueryState } from "../hooks/useApiQuery";
import { useSyncGuard } from "../hooks/useSyncGuard";
import { CreateUnknownNotice } from "../components/SyncNotice";
import { useMutation } from "../hooks/useMutation";
import { useTargets } from "../hooks/useReference";
import { useSearchState } from "../hooks/useSearchState";
import { t } from "../i18n";
import type { Audit, ComparisonListItem, Target } from "../types/api";
import { formatDate, shortId } from "../utils/format";

const PAGE = 25;

export function ComparisonsPage() {
  const { getOffset, update, params } = useSearchState();
  const offset = getOffset();
  const targets = useTargets();
  const list = useApiQuery(`comparisons?o=${offset}`, (s) =>
    api.comparisons({ limit: PAGE, offset }, s),
  );

  return (
    <>
      <PageHeader title={t.comparisons.title} subtitle={t.comparisons.subtitle} />
      {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
      <CreateComparison
        targets={targets.data?.items ?? []}
        targetsLoading={targets.loading}
        initialTarget={params.get("target") ?? ""}
        initialCandidate={params.get("candidate") ?? ""}
        listQuery={list}
      />
      <Panel title={t.comparisons.list} testId="comparisons-list">
        {list.loading && <Loading />}
        {list.error && <ErrorBox error={list.error} onRetry={list.reload} />}
        {list.data && list.data.total === 0 && <Empty>{t.comparisons.empty}</Empty>}
        {list.data && list.data.items.length > 0 && (
          <ComparisonTable items={list.data.items} targets={targets.byId} />
        )}
        {list.data && (
          <Pagination
            total={list.data.total}
            limit={PAGE}
            offset={offset}
            onChange={(o) => update({ offset: String(o) })}
          />
        )}
      </Panel>
    </>
  );
}

export function ComparisonTable({
  items,
  targets,
}: {
  items: ComparisonListItem[];
  targets: Map<string, Target>;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th>{t.audits.id}</th>
            <th>{t.comparisons.target}</th>
            <th>{t.comparisons.baseline}</th>
            <th>{t.comparisons.candidate}</th>
            <th>{t.comparisons.algorithm}</th>
            <th>{t.comparisons.created}</th>
          </tr>
        </thead>
        <tbody>
          {items.map((c) => (
            <tr key={c.id} data-testid="comparison-row">
              <td>
                <Link className="link mono" to={`/comparisons/${c.id}`}>
                  {shortId(c.id)}
                </Link>
              </td>
              <td>
                {targets.get(c.target_id)?.name ?? (
                  <span className="text-slate-500">{t.audits.unknownTarget}</span>
                )}
              </td>
              <td>
                <ModeBadge mode={c.baseline.mode} />{" "}
                <span className="mono text-slate-400">{shortId(c.baseline.id)}</span>
              </td>
              <td>
                <ModeBadge mode={c.candidate.mode} />{" "}
                <span className="mono text-slate-400">{shortId(c.candidate.id)}</span>
              </td>
              <td className="mono text-slate-300">{c.algorithm_version}</td>
              <td className="whitespace-nowrap text-slate-300">{formatDate(c.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function auditLabel(a: Audit): string {
  return `${t.enums.mode[a.mode]} · ${formatDate(a.finished_at ?? a.created_at)} · ${shortId(a.id)}`;
}

function CreateComparison({
  targets,
  targetsLoading,
  initialTarget,
  initialCandidate,
  listQuery,
}: {
  targets: Target[];
  targetsLoading: boolean;
  initialTarget: string;
  initialCandidate: string;
  listQuery: QueryState<unknown>;
}) {
  const navigate = useNavigate();
  const [targetId, setTargetId] = useState(initialTarget);
  const [baseline, setBaseline] = useState("");
  const [candidate, setCandidate] = useState(initialCandidate);
  const guard = useSyncGuard(listQuery);
  const chosenTarget = targets.some((x) => x.id === targetId) ? targetId : "";

  // Список аудитов API не фильтрует: выбираются все страницы (с ограничением), затем
  // остаются только завершённые аудиты выбранной цели.
  const audits = useApiQuery(chosenTarget ? `audits-all:${chosenTarget}` : null, (s) =>
    collectAll((limit, offset, sig) => api.audits(limit, offset, sig), s),
  );
  const completed = useMemo(
    () =>
      (audits.data?.items ?? []).filter(
        (a) => a.target_id === chosenTarget && a.status === "COMPLETED",
      ),
    [audits.data, chosenTarget],
  );
  const byId = new Map(completed.map((a) => [a.id, a]));
  const b = byId.get(baseline);
  const c = byId.get(candidate);
  const create = useMutation((body: { baseline_audit_id: string; candidate_audit_id: string }) =>
    api.createComparison(body),
  );

  const warnings: string[] = [];
  if (b && c && b.id === c.id) warnings.push(t.comparisons.sameAudit);
  if (b && c && b.id !== c.id && b.scenario_version !== c.scenario_version)
    warnings.push(t.comparisons.precheckScenario);
  if (b && c && b.id !== c.id && b.engine_version !== c.engine_version)
    warnings.push(t.comparisons.precheckEngine);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!b || !c || b.id === c.id) return;
    const result = await create.run({ baseline_audit_id: b.id, candidate_audit_id: c.id });
    // Пользователь ушёл со страницы: перехода и обновления состояния нет. Запрос мог быть
    // выполнен — результат виден в списке при повторном открытии (H2).
    if (result === null || !result.current) return;
    if (result.ok) {
      void navigate(`/comparisons/${result.value.data.id}`, {
        state: { existing: result.value.status === 200 },
      });
    } else if (result.error.ambiguous) {
      // Исход неизвестен: без автоматического повтора и без перехода; повтор — только после
      // проверки списка пользователем (H1).
      guard.begin(true);
    }
  };

  return (
    <Panel title={t.comparisons.create} testId="create-comparison">
      {targetsLoading ? (
        <Loading />
      ) : (
        <form className="space-y-4" onSubmit={submit}>
          <div className="grid gap-4 lg:grid-cols-[minmax(14rem,20rem)_1fr_auto_1fr] lg:items-end">
            <div>
              <label htmlFor="cmp-target" className="label">
                {t.comparisons.target}
              </label>
              <select
                id="cmp-target"
                className="input"
                value={chosenTarget}
                onChange={(e) => {
                  setTargetId(e.target.value);
                  setBaseline("");
                  setCandidate("");
                }}
              >
                <option value="">{t.audits.chooseTarget}</option>
                {targets.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.name}
                  </option>
                ))}
              </select>
            </div>
            <AuditSelect
              id="cmp-baseline"
              label={t.comparisons.baseline}
              value={b ? baseline : ""}
              audits={completed}
              onChange={setBaseline}
              disabled={!chosenTarget}
            />
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setBaseline(candidate);
                setCandidate(baseline);
              }}
              disabled={!b && !c}
              aria-label={t.comparisons.swap}
              title={t.comparisons.swap}
            >
              <ArrowLeftRight className="size-4" aria-hidden />
            </button>
            <AuditSelect
              id="cmp-candidate"
              label={t.comparisons.candidate}
              value={c ? candidate : ""}
              audits={completed}
              onChange={setCandidate}
              disabled={!chosenTarget}
            />
          </div>
          {audits.loading && <Loading />}
          {audits.error && <ErrorBox error={audits.error} onRetry={audits.reload} />}
          {audits.data?.truncated && (
            <Callout tone="warning">
              {t.common.truncated(audits.data.items.length, audits.data.total)}
            </Callout>
          )}
          {chosenTarget && audits.data && completed.length < 2 && (
            <Empty>{t.comparisons.noCompleted}</Empty>
          )}
          {warnings.map((w) => (
            <Callout key={w} tone="warning">
              {w}
            </Callout>
          ))}
          <div className="flex flex-wrap items-center gap-4">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!b || !c || b.id === c.id || create.pending || guard.unknownOutcome}
            >
              <GitCompareArrows className="size-4" aria-hidden />
              {create.pending ? t.common.sending : t.comparisons.submit}
            </button>
            <p className="text-xs text-slate-400">
              {t.comparisons.onlyCompleted} {t.comparisons.precheckNote}
            </p>
          </div>
          {create.error && <ErrorBox error={create.error} />}
          <CreateUnknownNotice guard={guard} kind="comparison" />
        </form>
      )}
    </Panel>
  );
}

function AuditSelect({
  id,
  label,
  value,
  audits,
  onChange,
  disabled,
}: {
  id: string;
  label: string;
  value: string;
  audits: Audit[];
  onChange: (v: string) => void;
  disabled: boolean;
}) {
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <select
        id={id}
        className="input"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled}
      >
        <option value="">{t.comparisons.chooseAudit}</option>
        {audits.map((a) => (
          <option key={a.id} value={a.id}>
            {auditLabel(a)}
          </option>
        ))}
      </select>
    </div>
  );
}
