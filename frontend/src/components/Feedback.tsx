import { AlertTriangle, Info, Loader2, RotateCw } from "lucide-react";
import type { ReactNode } from "react";
import type { ApiError } from "../api/client";
import { t } from "../i18n";
import { errorMessage, reasonText } from "../utils/errors";

export function Loading({ label = t.common.loading }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-6 text-slate-400" role="status" aria-live="polite">
      <Loader2 className="size-4 animate-spin motion-reduce:animate-none" aria-hidden />
      {label}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-ink-600 px-4 py-6 text-center text-slate-400">
      {children}
    </div>
  );
}

/** Ошибка API: понятное сообщение и технический код; сырые ответы и значения не выводятся. */
export function ErrorBox({
  error,
  onRetry,
  extra,
}: {
  error: ApiError;
  onRetry?: () => void;
  extra?: ReactNode;
}) {
  return (
    <div
      role="alert"
      data-testid="api-error"
      data-error-code={error.code ?? error.kind}
      className="flex items-start gap-3 rounded-md border border-rose-700/70 bg-rose-950/40 px-4 py-3 text-rose-100"
    >
      <AlertTriangle className="mt-0.5 size-5 shrink-0 text-rose-300" aria-hidden />
      <div className="min-w-0 flex-1 space-y-1">
        <p className="font-medium">{errorMessage(error)}</p>
        <p className="text-xs text-rose-200/80">
          {t.errors.code}:{" "}
          <span className="mono">
            {[
              error.code ?? (error.kind === "http" ? null : error.kind.toUpperCase()),
              error.status !== null ? `HTTP ${error.status}` : null,
            ]
              .filter(Boolean)
              .join(" · ")}
          </span>
        </p>
        {error.reasons.length > 0 && (
          <div className="text-sm">
            <span className="text-rose-200/80">{t.errors.reasonsTitle}:</span>
            <ul className="mt-1 list-disc pl-5">
              {error.reasons.map((r) => (
                <li key={r}>
                  {reasonText(r)} <span className="mono text-xs text-rose-200/70">{r}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {extra}
      </div>
      {onRetry && (
        <button type="button" className="btn btn-secondary shrink-0" onClick={onRetry}>
          <RotateCw className="size-4" aria-hidden />
          {t.common.retry}
        </button>
      )}
    </div>
  );
}

export function Callout({
  tone = "info",
  title,
  children,
  testId,
}: {
  tone?: "info" | "warning";
  title?: string;
  children: ReactNode;
  testId?: string;
}) {
  const style =
    tone === "warning"
      ? "border-amber-500/50 bg-amber-500/10 text-amber-100"
      : "border-cyan-700/50 bg-cyan-950/30 text-slate-200";
  const Icon = tone === "warning" ? AlertTriangle : Info;
  return (
    <div
      className={`flex items-start gap-3 rounded-md border px-4 py-3 text-sm ${style}`}
      data-testid={testId}
    >
      <Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div className="min-w-0 space-y-1">
        {title && <p className="font-semibold">{title}</p>}
        <div>{children}</div>
      </div>
    </div>
  );
}
