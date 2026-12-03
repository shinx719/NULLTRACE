import type { ReactNode } from "react";
// Визуализации строятся на SVG с числовыми атрибутами (без inline-стилей: CSP style-src 'self').
// Все значения — из агрегированных метрик API; графики только масштабируют их для отображения.
import { t } from "../../i18n";
import type { SetMetrics, Severity } from "../../types/api";
import { SEVERITIES } from "../../types/api";
import { SEVERITY_FILL } from "../severity";
import { formatInt } from "../../utils/format";

const W = 100; // ширина в единицах viewBox (в процентах ширины контейнера)

function scale(value: number, max: number): number {
  return max > 0 ? (Math.max(0, value) / max) * W : 0;
}

/** Сравнительные горизонтальные столбцы baseline / candidate для набора показателей. */
export function CompareBars({
  rows,
  testId,
}: {
  rows: readonly { label: string; baseline: number; candidate: number }[];
  testId?: string;
}) {
  const max = Math.max(1, ...rows.flatMap((r) => [r.baseline, r.candidate]));
  return (
    <div className="space-y-3" data-testid={testId}>
      <Legend />
      {rows.map((r) => (
        <figure
          key={r.label}
          className="space-y-1"
          aria-label={`${r.label}: baseline ${r.baseline}, candidate ${r.candidate}`}
        >
          <figcaption className="text-sm text-slate-300">{r.label}</figcaption>
          <Bar value={r.baseline} max={max} fill="fill-violet-400" label={t.comparisons.baseline} />
          <Bar value={r.candidate} max={max} fill="fill-cyan-400" label={t.comparisons.candidate} />
        </figure>
      ))}
    </div>
  );
}

function Bar({
  value,
  max,
  fill,
  label,
}: {
  value: number;
  max: number;
  fill: string;
  label: string;
}) {
  return (
    <div className="grid grid-cols-[6.5rem_1fr_3.5rem] items-center gap-2 text-xs">
      <span className="text-slate-400">{label}</span>
      <svg viewBox={`0 0 ${W} 6`} preserveAspectRatio="none" className="h-3.5 w-full" aria-hidden>
        <rect x="0" y="0" width={W} height="6" className="fill-ink-800" />
        <rect x="0" y="0" width={scale(value, max)} height="6" className={fill} />
      </svg>
      <span className="text-right font-semibold text-slate-100 tabular-nums">
        {formatInt(value)}
      </span>
    </div>
  );
}

function Legend() {
  return (
    <div className="flex gap-4 text-xs text-slate-400" aria-hidden>
      <span className="inline-flex items-center gap-1.5">
        <span className="size-2.5 rounded-sm bg-violet-400" /> {t.comparisons.baseline}
      </span>
      <span className="inline-flex items-center gap-1.5">
        <span className="size-2.5 rounded-sm bg-cyan-400" /> {t.comparisons.candidate}
      </span>
    </div>
  );
}

/**
 * Пересечение множеств: одна полоса из трёх сегментов (только baseline | общие | только candidate).
 * Длины сегментов пропорциональны счётчикам API; Жаккар не пересчитывается.
 */
export function SetOverlap({ metrics, testId }: { metrics: SetMetrics; testId?: string }) {
  const union = metrics.union_count;
  const a = scale(metrics.baseline_only_count, union);
  const c = scale(metrics.common_count, union);
  const b = scale(metrics.candidate_only_count, union);
  const label = `${t.comparisons.baselineOnly}: ${metrics.baseline_only_count}; ${t.comparisons.common}: ${metrics.common_count}; ${t.comparisons.candidateOnly}: ${metrics.candidate_only_count}`;
  return (
    <div className="space-y-2" data-testid={testId}>
      <svg
        viewBox={`0 0 ${W} 8`}
        preserveAspectRatio="none"
        className="h-5 w-full rounded"
        role="img"
        aria-label={label}
      >
        <rect x="0" y="0" width={W} height="8" className="fill-ink-800" />
        <rect x="0" y="0" width={a} height="8" className="fill-violet-400" />
        <rect x={a} y="0" width={c} height="8" className="fill-slate-400" />
        <rect x={a + c} y="0" width={b} height="8" className="fill-cyan-400" />
      </svg>
      <dl className="grid grid-cols-3 gap-2 text-xs">
        <Seg
          color="bg-violet-400"
          label={t.comparisons.baselineOnly}
          value={metrics.baseline_only_count}
          id="baseline-only"
        />
        <Seg
          color="bg-slate-400"
          label={t.comparisons.common}
          value={metrics.common_count}
          id="common"
        />
        <Seg
          color="bg-cyan-400"
          label={t.comparisons.candidateOnly}
          value={metrics.candidate_only_count}
          id="candidate-only"
        />
      </dl>
    </div>
  );
}

function Seg({
  color,
  label,
  value,
  id,
}: {
  color: string;
  label: string;
  value: number;
  id: string;
}) {
  return (
    <div>
      <dt className="flex items-center gap-1.5 text-slate-400">
        <span className={`size-2.5 shrink-0 rounded-sm ${color}`} aria-hidden />
        {label}
      </dt>
      <dd
        className="mt-0.5 text-lg font-semibold text-white tabular-nums"
        data-testid={`overlap-${id}`}
      >
        {formatInt(value)}
      </dd>
    </div>
  );
}

/** Распределение одного набора по категориям (например, находки аудита по severity). */
export function DistributionBars<K extends string>({
  keys,
  counts,
  label,
  fill,
  render,
  testId,
}: {
  keys: readonly K[];
  counts: Partial<Record<K, number>>;
  label: (k: K) => string;
  fill?: (k: K) => string;
  render?: (k: K) => ReactNode;
  testId?: string;
}) {
  const max = Math.max(1, ...keys.map((k) => counts[k] ?? 0));
  return (
    <div className="space-y-2" data-testid={testId}>
      {keys.map((k) => {
        const v = counts[k] ?? 0;
        return (
          <div
            key={k}
            className="grid grid-cols-[7rem_1fr_3rem] items-center gap-2 text-sm"
            aria-label={`${label(k)}: ${v}`}
          >
            <span>{render ? render(k) : label(k)}</span>
            <svg
              viewBox={`0 0 ${W} 6`}
              preserveAspectRatio="none"
              className="h-3 w-full"
              aria-hidden
            >
              <rect x="0" y="0" width={W} height="6" className="fill-ink-800" />
              <rect
                x="0"
                y="0"
                width={scale(v, max)}
                height="6"
                className={fill ? fill(k) : "fill-cyan-400"}
              />
            </svg>
            <span
              className="text-right font-semibold tabular-nums"
              data-testid={testId ? `${testId}-${k}` : undefined}
            >
              {formatInt(v)}
            </span>
          </div>
        );
      })}
    </div>
  );
}

/** Распределение severity: baseline и candidate по каждому уровню (из by_severity API). */
export function SeverityCompare({
  buckets,
}: {
  buckets: readonly { severity: Severity; baseline: number; candidate: number }[];
}) {
  const bySeverity = new Map(buckets.map((b) => [b.severity, b]));
  const rows = SEVERITIES.map((s) => ({
    severity: s,
    baseline: bySeverity.get(s)?.baseline ?? 0,
    candidate: bySeverity.get(s)?.candidate ?? 0,
  }));
  const max = Math.max(1, ...rows.flatMap((r) => [r.baseline, r.candidate]));
  return (
    <div className="space-y-3" data-testid="severity-compare">
      <Legend />
      {rows.map((r) => (
        <div key={r.severity} className="grid grid-cols-[6rem_1fr] items-center gap-3">
          <span className={`text-sm font-medium`}>
            <svg viewBox="0 0 10 10" className="mr-1.5 inline size-2.5" aria-hidden>
              <rect width="10" height="10" rx="2" className={SEVERITY_FILL[r.severity]} />
            </svg>
            {t.enums.severity[r.severity]}
          </span>
          <div>
            <Bar
              value={r.baseline}
              max={max}
              fill="fill-violet-400"
              label={t.comparisons.baseline}
            />
            <Bar
              value={r.candidate}
              max={max}
              fill="fill-cyan-400"
              label={t.comparisons.candidate}
            />
          </div>
        </div>
      ))}
    </div>
  );
}
