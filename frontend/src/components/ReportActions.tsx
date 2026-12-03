import { Download, ExternalLink } from "lucide-react";
import { useState } from "react";
import {
  REPORT_FORMATS,
  downloadReport,
  reportFilename,
  reportUrl,
  type ReportFormat,
  type ReportKind,
} from "../api/endpoints";
import { useMutation } from "../hooks/useMutation";
import { t } from "../i18n";
import { ErrorBox } from "./Feedback";

/** Сохранение полученного файла: временная ссылка на Blob, сразу освобождается. */
function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/**
 * Действия с отчётом (T-019): открыть HTML в новой вкладке, скачать HTML, PDF, JSON. Отчёт —
 * полный результат объекта; формируется backend. Загрузка — через fetch, чтобы показать состояние
 * формирования и понятную ошибку (например, REPORT_TOO_LARGE), а не JSON ошибки вместо файла.
 */
export function ReportActions({ kind, id }: { kind: ReportKind; id: string }) {
  const [active, setActive] = useState<ReportFormat | null>(null);
  const [ready, setReady] = useState<string | null>(null);
  const download = useMutation(
    (format: ReportFormat) => downloadReport(kind, id, format),
    `${kind}:${id}`,
  );

  const run = async (format: ReportFormat) => {
    setActive(format);
    setReady(null);
    const result = await download.run(format);
    // Пользователь ушёл со страницы или выбрал другой объект — файл не сохраняется.
    if (result === null || !result.current) return;
    setActive(null);
    if (result.ok) {
      const name = reportFilename(kind, id, format);
      saveBlob(result.value, name);
      setReady(name);
    }
  };

  return (
    <div className="space-y-3" data-testid="report-actions" data-kind={kind} data-id={id}>
      <div className="flex flex-wrap items-center gap-2">
        <a
          className="btn btn-secondary"
          href={reportUrl(kind, id, "html")}
          target="_blank"
          rel="noopener noreferrer"
          data-testid="report-open-html"
        >
          <ExternalLink className="size-4" aria-hidden />
          {t.reports.open}
        </a>
        {REPORT_FORMATS.map((format) => (
          <button
            key={format}
            type="button"
            className="btn btn-secondary"
            disabled={download.pending}
            onClick={() => void run(format)}
            data-testid={`report-download-${format}`}
          >
            <Download className="size-4" aria-hidden />
            {download.pending && active === format
              ? t.reports.preparing
              : t.reports.download[format]}
          </button>
        ))}
      </div>
      {download.pending && (
        <p role="status" className="text-sm text-slate-400">
          {t.reports.preparing}
        </p>
      )}
      {ready && (
        <p role="status" className="text-sm text-emerald-300" data-testid="report-ready">
          {t.reports.ready(ready)}
        </p>
      )}
      {download.error && <ErrorBox error={download.error} />}
    </div>
  );
}
