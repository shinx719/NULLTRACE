// Форматирование значений, полученных от API. Здесь нет расчёта метрик — только отображение.
import { t } from "../i18n";

const intFormat = new Intl.NumberFormat("ru-RU");
const ratioFormat = new Intl.NumberFormat("ru-RU", {
  minimumFractionDigits: 0,
  maximumFractionDigits: 6,
});
const percentFormat = new Intl.NumberFormat("ru-RU", {
  minimumFractionDigits: 0,
  maximumFractionDigits: 2,
  signDisplay: "exceptZero",
});
const dateFormat = new Intl.DateTimeFormat("ru-RU", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

export function formatInt(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value)
    ? intFormat.format(value)
    : t.common.none;
}

/** Коэффициент (например, Жаккара) — как пришёл от API (6 знаков), без перевода в проценты. */
export function formatRatio(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value)
    ? ratioFormat.format(value)
    : t.common.none;
}

/**
 * relative_change от API — дробь: для отображения умножается на 100. `null` означает «не
 * определено» (baseline = 0, candidate > 0). NaN и Infinity не отображаются.
 */
export function formatRelativeChange(value: number | null | undefined): string {
  if (value === null) return t.comparisons.undefinedChange;
  if (typeof value !== "number" || !Number.isFinite(value)) return t.common.none;
  return `${percentFormat.format(value * 100)} %`;
}

export function formatDate(value: string | null | undefined): string {
  if (!value) return t.common.none;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? t.common.none : dateFormat.format(date);
}

export function formatDuration(start: string | null, end: string | null): string {
  if (!start || !end) return t.common.none;
  const ms = new Date(end).getTime() - new Date(start).getTime();
  if (!Number.isFinite(ms) || ms < 0) return t.common.none;
  const total = Math.round(ms / 1000);
  const min = Math.floor(total / 60);
  const sec = total % 60;
  return min > 0 ? `${min} мин ${sec} с` : `${sec} с`;
}

export function formatCwe(cwe: number | null): string {
  return cwe === null ? t.results.cweNull : `CWE-${cwe}`;
}

export function formatStatuses(statuses: readonly number[]): string {
  return statuses.length ? statuses.join(", ") : t.common.none;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}
