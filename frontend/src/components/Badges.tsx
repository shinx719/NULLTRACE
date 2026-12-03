import { t } from "../i18n";
import { SEVERITY_STYLE } from "./severity";
import type {
  AuditMode,
  AuditStatus,
  Confidence,
  DiffGroup,
  ResponseClass,
  Severity,
} from "../types/api";

const STATUS_STYLE: Record<AuditStatus, string> = {
  QUEUED: "border-slate-500/60 bg-slate-500/10 text-slate-200",
  RUNNING: "border-cyan-400/60 bg-cyan-400/10 text-cyan-200",
  COMPLETED: "border-emerald-400/60 bg-emerald-400/10 text-emerald-200",
  FAILED: "border-rose-500/60 bg-rose-500/15 text-rose-200",
  CANCELLED: "border-amber-400/50 bg-amber-400/10 text-amber-200",
};

const GROUP_STYLE: Record<DiffGroup, string> = {
  BASELINE_ONLY: "border-violet-400/60 bg-violet-400/10 text-violet-200",
  CANDIDATE_ONLY: "border-cyan-400/60 bg-cyan-400/10 text-cyan-200",
  COMMON: "border-slate-400/60 bg-slate-400/10 text-slate-200",
};

const CLASS_STYLE: Record<ResponseClass, string> = {
  SUCCESS: "border-emerald-400/50 text-emerald-200",
  REDIRECT: "border-sky-400/50 text-sky-200",
  ACCESS_DENIED: "border-amber-400/50 text-amber-200",
  OTHER: "border-slate-500/50 text-slate-300",
};

export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className={`chip ${SEVERITY_STYLE[value]}`} data-severity={value}>
      {t.enums.severity[value]}
    </span>
  );
}

export function ConfidenceBadge({ value }: { value: Confidence }) {
  return (
    <span className="chip border-ink-600 text-slate-200" data-confidence={value}>
      {t.enums.confidence[value]}
    </span>
  );
}

export function StatusBadge({
  status,
  stopRequested,
}: {
  status: AuditStatus;
  stopRequested?: boolean;
}) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span className={`chip ${STATUS_STYLE[status]}`} data-status={status}>
        {t.enums.status[status]} <span className="mono opacity-70">{status}</span>
      </span>
      {stopRequested && status === "RUNNING" && (
        <span
          className="chip border-amber-400/60 bg-amber-400/10 text-amber-200"
          data-testid="stop-requested"
        >
          {t.audits.stopRequested}
        </span>
      )}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: AuditMode }) {
  return (
    <span className="chip border-ink-600 bg-ink-800 text-slate-100" data-mode={mode}>
      {t.enums.mode[mode]}
    </span>
  );
}

export function GroupBadge({ group }: { group: DiffGroup }) {
  return (
    <span className={`chip ${GROUP_STYLE[group]}`} data-group={group}>
      {t.enums.group[group]}
    </span>
  );
}

export function ClassChip({ value }: { value: ResponseClass }) {
  return <span className={`chip ${CLASS_STYLE[value]}`}>{t.enums.responseClass[value]}</span>;
}

export function MethodChip({ method }: { method: string }) {
  return <span className="chip mono border-ink-600 bg-ink-800 text-slate-200">{method}</span>;
}
