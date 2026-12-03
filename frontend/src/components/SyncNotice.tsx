import { RotateCw } from "lucide-react";
import type { useSyncGuard } from "../hooks/useSyncGuard";
import { t } from "../i18n";
import { Callout } from "./Feedback";

type Guard = ReturnType<typeof useSyncGuard>;

/** Состояние после изменяющего запроса: проверка, сбой обновления, неизвестный исход (H1). */
export function SyncNotice({ guard }: { guard: Guard }) {
  if (guard.syncFailed) {
    return (
      <Callout tone="warning" testId="sync-failed">
        <p>{t.sync.failed}</p>
        <button type="button" className="btn btn-secondary mt-2" onClick={guard.retry}>
          <RotateCw className="size-4" aria-hidden />
          {t.sync.retry}
        </button>
      </Callout>
    );
  }
  if (guard.syncing) {
    return (
      <p role="status" className="text-sm text-slate-400" data-testid="sync-checking">
        {t.sync.checking}
      </p>
    );
  }
  if (guard.unknownOutcome) {
    return (
      <Callout tone="warning" testId="sync-unknown">
        <p>{t.sync.unknownOutcome}</p>
        <button type="button" className="btn btn-ghost mt-2" onClick={guard.clear}>
          {t.sync.acknowledge}
        </button>
      </Callout>
    );
  }
  return null;
}

/**
 * Неоднозначное создание: повторная отправка заблокирована, пока список не обновлён и
 * пользователь явно не подтвердил, что проверил его.
 */
export function CreateUnknownNotice({
  guard,
  kind,
}: {
  guard: Guard;
  kind: keyof typeof t.sync.createUnknown;
}) {
  if (!guard.unknownOutcome) return null;
  return (
    <Callout tone="warning" testId="create-unknown">
      <p>
        {t.sync.createUnknown[kind]} {t.sync.createCheck}
      </p>
      {guard.syncFailed && <p className="mt-1">{t.sync.failed}</p>}
      <div className="mt-2 flex flex-wrap gap-2">
        {guard.syncFailed && (
          <button type="button" className="btn btn-secondary" onClick={guard.retry}>
            <RotateCw className="size-4" aria-hidden />
            {t.sync.retry}
          </button>
        )}
        <button
          type="button"
          className="btn btn-secondary"
          onClick={guard.clear}
          disabled={guard.syncing}
        >
          {t.sync.createChecked}
        </button>
      </div>
    </Callout>
  );
}
