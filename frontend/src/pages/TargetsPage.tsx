import { Pencil, Plus, Power } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, type TargetCreate } from "../api/endpoints";
import { ModeBadge } from "../components/Badges";
import { Callout, Empty, ErrorBox, Loading } from "../components/Feedback";
import { PageHeader, Panel } from "../components/Layout";
import { Pagination } from "../components/Pagination";
import { ScopeFields } from "../components/ScopeFields";
import { useApiQuery, type QueryState } from "../hooks/useApiQuery";
import { useSyncGuard } from "../hooks/useSyncGuard";
import { CreateUnknownNotice, SyncNotice } from "../components/SyncNotice";
import { useMutation } from "../hooks/useMutation";
import { useSearchState } from "../hooks/useSearchState";
import { t } from "../i18n";
import type { LabProfile, Page, Target, WebStand } from "../types/api";
import { formatDate } from "../utils/format";

const PAGE = 25;
/** Та же проверка, что в API: 1–200 символов без управляющих (после обрезки пробелов). */
function validName(name: string): boolean {
  const v = name.trim();
  if (v.length === 0 || v.length > 200) return false;
  for (const ch of v) {
    const code = ch.codePointAt(0) ?? 0;
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

export function TargetsPage() {
  const { getOffset, update } = useSearchState();
  const offset = getOffset();
  const profiles = useApiQuery("lab-profiles", (s) => api.labProfiles(s));
  const stands = useApiQuery("web-stands", (s) => api.webStands(s));
  const targets = useApiQuery(`targets?o=${offset}`, (s) => api.targets(PAGE, offset, s));

  return (
    <>
      <PageHeader title={t.targets.title} subtitle={t.targets.subtitle} />
      <div className="grid gap-6 xl:grid-cols-[1fr_26rem]">
        <Panel title={t.targets.profiles}>
          <Callout>{t.targets.profilesHint}</Callout>
          {profiles.loading && <Loading />}
          {profiles.error && <ErrorBox error={profiles.error} onRetry={profiles.reload} />}
          {profiles.data && profiles.data.length === 0 && <Empty>{t.targets.noProfiles}</Empty>}
          {profiles.data && profiles.data.length > 0 && (
            <ul className="grid gap-3 md:grid-cols-2">
              {profiles.data.map((p) => (
                <ProfileCard key={p.id} profile={p} />
              ))}
            </ul>
          )}
        </Panel>
        <CreateTarget profiles={profiles.data ?? []} stands={stands.data ?? []} query={targets} />
      </div>
      {stands.error && <ErrorBox error={stands.error} onRetry={stands.reload} />}
      <Panel title={t.targets.list} testId="targets-list">
        {targets.loading && <Loading />}
        {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
        {targets.data && targets.data.total === 0 && <Empty>{t.targets.empty}</Empty>}
        {targets.data && targets.data.items.length > 0 && (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>{t.targets.name}</th>
                  <th>{t.targets.source}</th>
                  <th>{t.targets.state}</th>
                  <th>{t.targets.createdAt}</th>
                  <th className="text-right">{t.targets.audits}</th>
                </tr>
              </thead>
              <tbody>
                {targets.data.items.map((target) => (
                  <TargetRow key={target.id} target={target} query={targets} />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {targets.data && (
          <Pagination
            total={targets.data.total}
            limit={PAGE}
            offset={offset}
            onChange={(o) => update({ offset: String(o) })}
          />
        )}
      </Panel>
    </>
  );
}

function ProfileCard({ profile }: { profile: LabProfile }) {
  return (
    <li className="rounded-md border border-ink-700 bg-ink-850 p-4" data-testid="lab-profile">
      <div className="flex items-start justify-between gap-2">
        <div>
          <p className="font-semibold text-white">{profile.name}</p>
          <p className="mono text-slate-400">{profile.id}</p>
        </div>
        <span
          className={`chip ${profile.available ? "border-emerald-400/50 text-emerald-200" : "border-slate-500 text-slate-400"}`}
        >
          {profile.available ? t.targets.profileRegistered : t.targets.profileUnavailable}
        </span>
      </div>
      <p className="mt-2 text-sm whitespace-pre-line text-slate-300">{profile.description}</p>
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
        <dt className="text-slate-400">{t.targets.scenario}</dt>
        <dd className="mono break-all">{profile.scenario_version}</dd>
        <dt className="text-slate-400">{t.targets.modes}</dt>
        <dd className="flex flex-wrap gap-1">
          {profile.supported_modes.map((m) => (
            <ModeBadge key={m} mode={m} />
          ))}
        </dd>
      </dl>
    </li>
  );
}

type TargetsQuery = QueryState<Page<Target>>;

function CreateTarget({
  profiles,
  stands,
  query,
}: {
  profiles: LabProfile[];
  stands: WebStand[];
  query: TargetsQuery;
}) {
  const guard = useSyncGuard(query);
  const available = profiles.filter((p) => p.available);
  const [name, setName] = useState("");
  const [profileId, setProfileId] = useState("");
  const [created, setCreated] = useState<string | null>(null);
  const [web, setWeb] = useState(false);
  const [standId, setStandId] = useState("");
  const [routes, setRoutes] = useState<string[]>([]);
  const [declared, setDeclared] = useState(false);
  const create = useMutation((body: TargetCreate) => api.createTarget(body));
  const chosen = profileId || available[0]?.id || "";
  const stand = stands.find((x) => x.stand_id === standId) ?? stands[0];
  const nameOk = validName(name);
  const ready = web ? stand !== undefined && routes.length > 0 && declared : chosen !== "";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!nameOk || !ready) return;
    setCreated(null);
    const result = await create.run(
      web && stand
        ? {
            name: name.trim(),
            target_type: "WEB_APPLICATION",
            stand_id: stand.stand_id,
            route_ids: routes,
            declaration: true,
          }
        : { name: name.trim(), lab_profile_id: chosen },
    );
    // Ушли со страницы — побочных эффектов нет; цель (если создана) видна в списке (H2).
    if (result === null || !result.current) return;
    if (result.ok) {
      setCreated(result.value.data.name);
      setName("");
      setRoutes([]);
      setDeclared(false);
      query.reload();
    } else if (result.error.ambiguous) {
      // Исход неизвестен: без автоматического повтора; повтор — после проверки списка (H1).
      guard.begin(true);
    }
  };

  return (
    <Panel title={t.targets.create} testId="create-target">
      <form className="space-y-4" onSubmit={submit}>
        <div>
          <label htmlFor="target-name" className="label">
            {t.targets.name}
          </label>
          <input
            id="target-name"
            className="input"
            value={name}
            maxLength={200}
            placeholder={t.targets.namePlaceholder}
            onChange={(e) => setName(e.target.value)}
            aria-invalid={name !== "" && !nameOk}
          />
          {name !== "" && !nameOk && (
            <p className="mt-1 text-xs text-rose-300">{t.targets.nameInvalid}</p>
          )}
        </div>
        {stands.length > 0 && (
          <div>
            <label htmlFor="target-type" className="label">
              {t.targets.type}
            </label>
            <select
              id="target-type"
              className="input"
              value={web ? "web" : "lab"}
              onChange={(e) => setWeb(e.target.value === "web")}
            >
              <option value="lab">{t.targets.typeLab}</option>
              <option value="web">{t.targets.typeWeb}</option>
            </select>
          </div>
        )}
        {web && stand ? (
          <>
            <div>
              <label htmlFor="target-stand" className="label">
                {t.targets.stand}
              </label>
              <select
                id="target-stand"
                className="input"
                value={stand.stand_id}
                onChange={(e) => {
                  setStandId(e.target.value);
                  setRoutes([]);
                }}
              >
                {stands.map((x) => (
                  <option key={x.stand_id} value={x.stand_id}>
                    {x.display_name} ({x.stand_id})
                  </option>
                ))}
              </select>
            </div>
            <ScopeFields
              stand={stand}
              selected={routes}
              onSelect={setRoutes}
              declared={declared}
              onDeclare={setDeclared}
            />
          </>
        ) : (
          <div>
            <label htmlFor="target-profile" className="label">
              {t.targets.profile}
            </label>
            <select
              id="target-profile"
              className="input"
              value={chosen}
              onChange={(e) => setProfileId(e.target.value)}
              disabled={available.length === 0}
            >
              {available.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.id})
                </option>
              ))}
            </select>
          </div>
        )}
        <p className="text-xs text-slate-400">
          {web ? t.targets.webNote : t.targets.noArbitraryTarget}
        </p>
        <button
          type="submit"
          className="btn btn-primary"
          disabled={!nameOk || !ready || create.pending || guard.unknownOutcome}
        >
          <Plus className="size-4" aria-hidden />
          {create.pending ? t.common.sending : t.targets.createSubmit}
        </button>
        {created && (
          <p role="status" className="text-sm text-emerald-300">
            {t.targets.created}
          </p>
        )}
        {create.error && <ErrorBox error={create.error} />}
        <CreateUnknownNotice guard={guard} kind="target" />
      </form>
    </Panel>
  );
}

function TargetRow({ target, query }: { target: Target; query: TargetsQuery }) {
  const guard = useSyncGuard(query);
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(target.name);
  const patch = useMutation((body: { name?: string; enabled?: boolean }) =>
    api.updateTarget(target.id, body),
  );

  const apply = async (body: { name?: string; enabled?: boolean }) => {
    const result = await patch.run(body);
    if (result === null || !result.current) return;
    if (result.ok) setEditing(false);
    // После любого исхода действия строки заблокированы до подтверждённого обновления списка:
    // переключение состояния вычисляется из текущего значения и не должно опираться на устаревшее.
    guard.begin(!result.ok && result.error.ambiguous);
  };

  return (
    <tr data-testid="target-row" data-target-name={target.name}>
      <td className="min-w-64">
        {editing ? (
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (validName(name)) void apply({ name: name.trim() });
            }}
          >
            <input
              className="input"
              value={name}
              maxLength={200}
              aria-label={t.targets.name}
              onChange={(e) => setName(e.target.value)}
            />
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!validName(name) || patch.pending || guard.syncing}
            >
              {t.common.save}
            </button>
            <button
              type="button"
              className="btn btn-ghost"
              onClick={() => {
                setEditing(false);
                setName(target.name);
                patch.reset();
              }}
            >
              {t.common.cancel}
            </button>
          </form>
        ) : (
          <div className="flex items-center gap-2">
            <span className="font-medium text-white">{target.name}</span>
            <button
              type="button"
              className="btn btn-ghost px-2 py-1"
              aria-label={`${t.targets.rename}: ${target.name}`}
              title={t.targets.rename}
              onClick={() => {
                setName(target.name);
                setEditing(true);
              }}
            >
              <Pencil className="size-3.5" aria-hidden />
            </button>
          </div>
        )}
        {patch.error && (
          <div className="mt-2">
            <ErrorBox error={patch.error} />
          </div>
        )}
        <div className="mt-2">
          <SyncNotice guard={guard} />
        </div>
      </td>
      <td>
        <span className="mono">
          {target.target_type === "EXTERNAL_SITE"
            ? t.targets.typeSite
            : (target.lab_profile_id ?? target.stand_id)}
        </span>
        {target.target_type === "WEB_APPLICATION" && (
          <Link className="link ml-3" to={`/targets/${target.id}`}>
            {t.targets.scope}
          </Link>
        )}
      </td>
      <td>
        <div className="flex items-center gap-2">
          <span
            className={`chip ${target.enabled ? "border-emerald-400/50 text-emerald-200" : "border-slate-500 text-slate-400"}`}
            data-testid="target-state"
          >
            {target.enabled ? t.targets.enabled : t.targets.disabled}
          </span>
          <button
            type="button"
            className="btn btn-ghost px-2 py-1 text-xs"
            disabled={patch.pending || guard.syncing}
            onClick={() => void apply({ enabled: !target.enabled })}
          >
            <Power className="size-3.5" aria-hidden />
            {target.enabled ? t.targets.disable : t.targets.enable}
          </button>
        </div>
      </td>
      <td className="whitespace-nowrap text-slate-300">{formatDate(target.created_at)}</td>
      <td className="text-right whitespace-nowrap">
        {target.target_type !== "EXTERNAL_SITE" && (
          <Link className="link" to={`/audits?target=${target.id}`}>
            {t.targets.newAuditFor}
          </Link>
        )}
      </td>
    </tr>
  );
}
