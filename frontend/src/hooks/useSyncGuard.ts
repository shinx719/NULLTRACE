import { useCallback, useState } from "react";
import type { QueryState } from "./useApiQuery";

interface Pending {
  /** Номер последнего запроса, начатого до завершения операции. */
  mark: number;
  ambiguous: boolean;
}

/**
 * Состояние после изменяющего запроса (H1):
 * - `syncing` — ждём ответ на чтение, начатое после операции; конфликтующие действия запрещены;
 * - `syncFailed` — перечитать не удалось: показано устаревшее состояние, действия запрещены,
 *   доступен повтор чтения (GET, не POST);
 * - `unknownOutcome` — ответ на операцию не получен; даже после успешного чтения это не
 *   доказательство того, что операция не выполнена, — пользователь проверяет результат сам.
 */
export function useSyncGuard(
  query: Pick<QueryState<unknown>, "syncedSeq" | "mark" | "reload" | "error" | "refreshing">,
) {
  const [pending, setPending] = useState<Pending | null>(null);
  const { syncedSeq, mark, reload } = query;

  const begin = useCallback(
    (ambiguous: boolean) => {
      setPending({ mark: mark(), ambiguous });
      reload();
    },
    [mark, reload],
  );
  const clear = useCallback(() => setPending(null), []);

  const syncing = pending !== null && syncedSeq <= pending.mark;
  return {
    begin,
    clear,
    syncing,
    syncFailed: syncing && query.error !== undefined && !query.refreshing,
    unknownOutcome: pending?.ambiguous === true,
    retry: reload,
  };
}
