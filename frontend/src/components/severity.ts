import type { Severity } from "../types/api";

// Цвет всегда дублируется текстовой подписью (доступность, проектор).
export const SEVERITY_STYLE: Record<Severity, string> = {
  HIGH: "border-rose-500/60 bg-rose-500/15 text-rose-200",
  MEDIUM: "border-orange-400/60 bg-orange-400/15 text-orange-200",
  LOW: "border-yellow-300/60 bg-yellow-300/10 text-yellow-100",
  INFO: "border-sky-400/60 bg-sky-400/10 text-sky-200",
  UNKNOWN: "border-slate-500/60 bg-slate-500/10 text-slate-300",
};

/** Цвет заливки для графиков (SVG fill). */
export const SEVERITY_FILL: Record<Severity, string> = {
  HIGH: "fill-rose-500",
  MEDIUM: "fill-orange-400",
  LOW: "fill-yellow-300",
  INFO: "fill-sky-400",
  UNKNOWN: "fill-slate-500",
};
