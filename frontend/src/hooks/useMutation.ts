import { useCallback, useRef, useState } from "react";
import { toApiError, type ApiError } from "../api/client";

export type MutationResult<R> = { ok: true; value: R } | { ok: false; error: ApiError };

/**
 * Изменяющий запрос: без автоматических повторов, повторный вызов во время выполнения
 * игнорируется (защита от двойного нажатия). Если исход неоднозначен (сеть, тайм-аут, 5xx),
 * вызывающая сторона перечитывает состояние с backend.
 */
export function useMutation<A, R>(fn: (arg: A) => Promise<R>) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const busy = useRef(false);

  const run = useCallback(
    async (arg: A): Promise<MutationResult<R> | null> => {
      if (busy.current) return null;
      busy.current = true;
      setPending(true);
      setError(null);
      try {
        return { ok: true, value: await fn(arg) };
      } catch (e) {
        const apiError = toApiError(e);
        setError(apiError);
        return { ok: false, error: apiError };
      } finally {
        busy.current = false;
        setPending(false);
      }
    },
    [fn],
  );

  const reset = useCallback(() => setError(null), []);
  return { run, pending, error, reset };
}
