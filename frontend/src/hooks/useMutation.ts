import { useCallback, useEffect, useRef, useState } from "react";
import { toApiError, type ApiError } from "../api/client";

/**
 * Итог изменяющего запроса. `current = false` — компонент размонтирован или сменился контекст
 * операции (другой объект): побочные эффекты (переход, обновление состояния) не выполняются.
 * Это не означает, что запрос не выполнен на сервере.
 */
export type MutationResult<R> = ({ ok: true; value: R } | { ok: false; error: ApiError }) & {
  current: boolean;
};

/**
 * Изменяющий запрос: без автоматических повторов, повторный вызов во время выполнения
 * игнорируется (защита от двойного нажатия). Запрос не отменяется при уходе со страницы.
 * Если исход неоднозначен (сеть, тайм-аут, 5xx без кода), вызывающая сторона блокирует
 * конфликтующие действия до подтверждённого обновления состояния (useSyncGuard).
 */
export function useMutation<A, R>(fn: (arg: A) => Promise<R>, context = "") {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const busy = useRef(false);
  const mounted = useRef(true);
  const contextRef = useRef(context);
  useEffect(() => {
    contextRef.current = context;
  }, [context]);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const run = useCallback(
    async (arg: A): Promise<MutationResult<R> | null> => {
      if (busy.current) return null;
      busy.current = true;
      const startedIn = contextRef.current;
      const isCurrent = () => mounted.current && contextRef.current === startedIn;
      setPending(true);
      setError(null);
      try {
        const value = await fn(arg);
        return { ok: true, value, current: isCurrent() };
      } catch (e) {
        const apiError = toApiError(e);
        if (isCurrent()) setError(apiError);
        return { ok: false, error: apiError, current: isCurrent() };
      } finally {
        busy.current = false;
        if (mounted.current) setPending(false);
      }
    },
    [fn],
  );

  const reset = useCallback(() => setError(null), []);
  return { run, pending, error, reset };
}
