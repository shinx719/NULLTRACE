import { t } from "../i18n";
import type { WebStand } from "../types/api";
import { MethodChip } from "./Badges";

/** Выбор маршрутов из манифеста стенда и декларация. Адреса и параметры не вводятся. */
export function ScopeFields({
  stand,
  selected,
  onSelect,
  declared,
  onDeclare,
}: {
  stand: WebStand;
  selected: readonly string[];
  onSelect: (next: string[]) => void;
  declared: boolean;
  onDeclare: (value: boolean) => void;
}) {
  const all = stand.routes.map((r) => r.route_id);
  return (
    <>
      <fieldset>
        <legend className="label">{t.scope.routes}</legend>
        <div className="mb-2 flex items-center gap-2 text-xs text-slate-400">
          <span data-testid="routes-selected">
            {t.scope.routesSelected(selected.length, all.length)}
          </span>
          <button
            type="button"
            className="btn btn-ghost px-2 py-1 text-xs"
            onClick={() => onSelect(selected.length === all.length ? [] : all)}
          >
            {selected.length === all.length ? t.scope.clearRoutes : t.scope.allRoutes}
          </button>
        </div>
        <ul className="max-h-72 space-y-1 overflow-y-auto rounded-md border border-ink-700 p-2">
          {stand.routes.map((r) => (
            <li key={r.route_id}>
              <label className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 text-sm hover:bg-ink-800">
                <input
                  type="checkbox"
                  className="accent-cyan-400"
                  checked={selected.includes(r.route_id)}
                  onChange={(e) =>
                    // Порядок — как в манифесте, а не порядок нажатий.
                    onSelect(
                      all.filter((id) =>
                        id === r.route_id ? e.target.checked : selected.includes(id),
                      ),
                    )
                  }
                />
                <MethodChip method={r.method} />
                <span className="mono break-all">{r.path_template}</span>
              </label>
            </li>
          ))}
        </ul>
      </fieldset>
      <label className="flex cursor-pointer items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-1 accent-cyan-400"
          checked={declared}
          onChange={(e) => onDeclare(e.target.checked)}
        />
        <span>
          {t.scope.declaration}
          <span className="block text-xs text-slate-400">{t.scope.declarationNote}</span>
        </span>
      </label>
    </>
  );
}
