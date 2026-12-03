import { ShieldAlert } from "lucide-react";
import { t } from "../i18n";
import type { Notice } from "../types/api";

/**
 * REQ-027: предупреждение ABSENCE_IS_NOT_REMEDIATION рядом с результатами сравнения и
 * обязательные ограничения интерпретации. Текст — из словаря UI по коду предупреждения API.
 */
export function InterpretationNotice({ notice, compact }: { notice: Notice; compact?: boolean }) {
  const known = notice.code === "ABSENCE_IS_NOT_REMEDIATION";
  return (
    <aside
      className="flex items-start gap-3 rounded-md border border-amber-500/50 bg-amber-500/10 px-4 py-3 text-sm text-amber-50"
      data-testid="req027-notice"
      data-notice-code={notice.code}
      aria-label={t.req027.title}
    >
      <ShieldAlert className="mt-0.5 size-5 shrink-0 text-amber-300" aria-hidden />
      <div className="space-y-1.5">
        <p>
          <span className="font-semibold">{t.req027.title}.</span>{" "}
          {known ? t.req027.ABSENCE_IS_NOT_REMEDIATION : t.req027.unknownNotice}{" "}
          <span className="mono text-xs text-amber-200/70">{notice.code}</span>
        </p>
        {!compact && (
          <ul className="list-disc space-y-0.5 pl-5 text-amber-100/90">
            {t.req027.points.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        )}
      </div>
    </aside>
  );
}
