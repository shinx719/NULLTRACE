import type { ReactNode } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { t } from "../i18n";

/** Пагинация через API: смещение передаётся в запрос, total — из ответа backend. */
export function Pagination({
  total,
  limit,
  offset,
  onChange,
  disabled,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
  disabled?: boolean;
}) {
  if (total <= limit && offset === 0) return null;
  const from = total === 0 ? 0 : Math.min(offset + 1, total);
  const to = Math.min(offset + limit, total);
  return (
    <nav
      className="flex items-center justify-between gap-3 pt-2 text-sm"
      aria-label="Пагинация"
      data-testid="pagination"
    >
      <span className="text-slate-400 tabular-nums" data-testid="pagination-range">
        {offset >= total ? t.common.emptyPage(total) : t.common.pageRange(from, to, total)}
      </span>
      <div className="flex gap-2">
        <button
          type="button"
          className="btn btn-secondary"
          disabled={disabled || offset === 0}
          onClick={() => onChange(Math.max(0, offset - limit))}
        >
          <ChevronLeft className="size-4" aria-hidden />
          {t.common.prev}
        </button>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={disabled || offset + limit >= total}
          onClick={() => onChange(offset + limit)}
        >
          {t.common.next}
          <ChevronRight className="size-4" aria-hidden />
        </button>
      </div>
    </nav>
  );
}

export function Tabs<V extends string>({
  value,
  options,
  onChange,
  label,
}: {
  value: V;
  options: readonly { value: V; label: string; count?: number }[];
  onChange: (value: V) => void;
  label: string;
}) {
  return (
    <div role="tablist" aria-label={label} className="flex gap-1 border-b border-ink-700">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="tab"
          aria-selected={o.value === value}
          className={`-mb-px border-b-2 px-4 py-2.5 text-sm font-medium ${
            o.value === value
              ? "border-cyan-400 text-cyan-200"
              : "border-transparent text-slate-400 hover:text-slate-100"
          }`}
          onClick={() => onChange(o.value)}
        >
          {o.label}
          {o.count !== undefined && (
            <span className="ml-2 text-slate-500 tabular-nums">{o.count}</span>
          )}
        </button>
      ))}
    </div>
  );
}

/** Набор переключателей для повторяемого фильтра (например, severity). */
export function ToggleGroup<V extends string>({
  label,
  values,
  selected,
  render,
  onChange,
}: {
  label: string;
  values: readonly V[];
  selected: readonly V[];
  render: (v: V) => ReactNode;
  onChange: (next: V[]) => void;
}) {
  return (
    <fieldset className="flex flex-wrap items-center gap-2">
      <legend className="sr-only">{label}</legend>
      <span className="text-sm text-slate-400" aria-hidden>
        {label}:
      </span>
      {values.map((v) => {
        const on = selected.includes(v);
        return (
          <button
            key={v}
            type="button"
            aria-pressed={on}
            className={`rounded-md border px-1.5 py-1 ${on ? "border-cyan-400 bg-cyan-500/10" : "border-transparent opacity-70 hover:opacity-100"}`}
            onClick={() => onChange(on ? selected.filter((x) => x !== v) : [...selected, v])}
          >
            {render(v)}
          </button>
        );
      })}
    </fieldset>
  );
}
