import { Plus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { api } from "../api/endpoints";
import { ModeBadge, StatusBadge } from "../components/Badges";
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
import { AUDIT_MODES, type Audit, type AuditMode, type Target } from "../types/api";
import { formatDate, formatDuration, shortId } from "../utils/format";

const PAGE = 25;
export const POLL_MS = 2_000;

export function AuditsPage() {
  const { getOffset, update, params } = useSearchState();
  const offset = getOffset();
  const targets = useTargets();
  const audits = useApiQuery(`audits?o=${offset}`, (s) => api.audits(PAGE, offset, s), {
    // Опрос только пока на странице есть выполняющиеся аудиты.
    pollMs: (page) => (page.items.some((a) => a.status === "RUNNING") ? POLL_MS : null),
  });

  return (
    <>
      <PageHeader title={t.audits.title} subtitle={t.audits.subtitle} />
      <CreateAudit
        targets={targets.data?.items ?? []}
        targetsLoading={targets.loading}
        initialTarget={params.get("target") ?? ""}
        listQuery={audits}
      />
      {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
      <Panel title={t.audits.history} testId="audits-list">
        {audits.loading && <Loading />}
        {audits.error && <ErrorBox error={audits.error} onRetry={audits.reload} />}
        {audits.data && audits.data.total === 0 && <Empty>{t.audits.empty}</Empty>}
        {audits.data && audits.data.items.length > 0 && (
          <AuditTable audits={audits.data.items} targets={targets.byId} />
        )}
        {audits.data && (
          <Pagination
            total={audits.data.total}
            limit={PAGE}
            offset={offset}
            onChange={(o) => update({ offset: String(o) })}
          />
        )}
      </Panel>
    </>
  );
}

export function AuditTable({ audits, targets }: { audits: Audit[]; targets: Map<string, Target> }) {
  return (
    <div className="overflow-x-auto">
      <table className="table">
        <thead>
          <tr>
            <th>{t.audits.id}</th>
            <th>{t.audits.target}</th>
            <th>{t.audits.mode}</th>
            <th>{t.audits.status}</th>
            <th>{t.audits.created}</th>
            <th>{t.audits.duration}</th>
          </tr>
        </thead>
        <tbody>
          {audits.map((a) => (
            <tr key={a.id} data-testid="audit-row" data-audit-id={a.id}>
              <td>
                <Link className="link mono" to={`/audits/${a.id}`}>
                  {shortId(a.id)}
                </Link>
              </td>
              <td>
                {targets.get(a.target_id)?.name ?? (
                  <span className="text-slate-500">{t.audits.unknownTarget}</span>
                )}
              </td>
              <td>
                <ModeBadge mode={a.mode} />
              </td>
              <td>
                <StatusBadge status={a.status} stopRequested={a.cancel_requested} />
              </td>
              <td className="whitespace-nowrap text-slate-300">{formatDate(a.created_at)}</td>
              <td className="whitespace-nowrap text-slate-300">
                {formatDuration(a.started_at, a.finished_at)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CreateAudit({
  targets,
  targetsLoading,
  initialTarget,
  listQuery,
}: {
  targets: Target[];
  targetsLoading: boolean;
  initialTarget: string;
  listQuery: QueryState<unknown>;
}) {
  const navigate = useNavigate();
  // Аудит внешнего сайта сервер отклоняет всегда (EXTERNAL_SITE_DISABLED).
  const enabled = targets.filter((x) => x.enabled && x.target_type !== "EXTERNAL_SITE");
  const [targetId, setTargetId] = useState(initialTarget);
  const [mode, setMode] = useState<AuditMode>("BLACK_BOX");
  const [profileId, setProfileId] = useState("");
  const guard = useSyncGuard(listQuery);
  const create = useMutation(
    (body: { target_id: string; mode: AuditMode; auth_profile_id?: string }) =>
      api.createAudit(body),
  );
  const target = enabled.find((x) => x.id === targetId);
  const web = target?.target_type === "WEB_APPLICATION";
  // Профиль выбирается только для GRAY_BOX веб-цели; значений секретов в API нет.
  const needsProfile = web && mode === "GRAY_BOX";
  const profiles = useApiQuery(needsProfile ? `auth-profiles:${targetId}` : null, (s) =>
    api.authProfiles(targetId, s),
  );
  const profile = profiles.data?.find((p) => p.id === profileId) ?? profiles.data?.[0];
  const chosen = enabled.some((x) => x.id === targetId) ? targetId : "";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!chosen || (needsProfile && !profile)) return;
    const result = await create.run({
      target_id: chosen,
      mode,
      ...(needsProfile && profile ? { auth_profile_id: profile.id } : {}),
    });
    // Пользователь ушёл со страницы: перехода и обновления состояния нет. Запрос мог быть
    // выполнен — результат виден в списке при повторном открытии (H2).
    if (result === null || !result.current) return;
    if (result.ok) {
      void navigate(`/audits/${result.value.data.id}`);
    } else if (result.error.ambiguous) {
      // Исход неизвестен: без автоматического повтора и без перехода; повтор — только после
      // проверки списка пользователем (H1).
      guard.begin(true);
    }
  };

  return (
    <Panel title={t.audits.create} testId="create-audit">
      {targetsLoading ? (
        <Loading />
      ) : enabled.length === 0 ? (
        <Empty>
          {t.audits.noEnabledTargets}{" "}
          <Link className="link" to="/targets">
            {t.nav.targets}
          </Link>
        </Empty>
      ) : (
        <form
          className="grid gap-4 lg:grid-cols-[minmax(16rem,24rem)_1fr_auto] lg:items-end"
          onSubmit={submit}
        >
          <div>
            <label htmlFor="audit-target" className="label">
              {t.audits.target}
            </label>
            <select
              id="audit-target"
              className="input"
              value={chosen}
              onChange={(e) => setTargetId(e.target.value)}
            >
              <option value="">{t.audits.chooseTarget}</option>
              {enabled.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
          </div>
          <fieldset>
            <legend className="label">{t.audits.mode}</legend>
            <div className="grid gap-2 sm:grid-cols-2">
              {AUDIT_MODES.map((m) => (
                <label
                  key={m}
                  className={`flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm ${
                    mode === m ? "border-cyan-500 bg-cyan-500/10" : "border-ink-600"
                  }`}
                >
                  <input
                    type="radio"
                    name="audit-mode"
                    value={m}
                    checked={mode === m}
                    onChange={() => setMode(m)}
                    className="mt-1 accent-cyan-400"
                  />
                  <span>
                    <span className="font-semibold">{t.enums.mode[m]}</span>
                    <span className="block text-xs text-slate-400">
                      {web ? t.audits.webModeHint[m] : t.audits.modeHint[m]}
                    </span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={
              !chosen || (needsProfile && !profile) || create.pending || guard.unknownOutcome
            }
          >
            <Plus className="size-4" aria-hidden />
            {create.pending ? t.common.sending : t.audits.createSubmit}
          </button>
        </form>
      )}
      {needsProfile && (
        <div className="max-w-sm space-y-1" data-testid="auth-profile">
          {profiles.loading && <Loading />}
          {profiles.error && <ErrorBox error={profiles.error} onRetry={profiles.reload} />}
          {profiles.data && !profile && <Callout tone="warning">{t.audits.noAuthProfile}</Callout>}
          {profile && (
            <>
              <label htmlFor="audit-auth-profile" className="label">
                {t.audits.authProfile}
              </label>
              <select
                id="audit-auth-profile"
                className="input"
                value={profile.id}
                onChange={(e) => setProfileId(e.target.value)}
              >
                {profiles.data?.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.secret_slot} ({p.auth_kind})
                  </option>
                ))}
              </select>
              <p className="text-xs text-slate-400">{t.audits.authProfileHint}</p>
            </>
          )}
        </div>
      )}
      {web && (
        <p className="text-sm">
          <Link className="link" to={`/targets/${targetId}`}>
            {t.audits.scopeLink}
          </Link>
        </p>
      )}
      <Callout>{t.audits.createdHint}</Callout>
      {create.error && <ErrorBox error={create.error} />}
      <CreateUnknownNotice guard={guard} kind="audit" />
    </Panel>
  );
}
