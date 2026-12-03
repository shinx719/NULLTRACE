import { useCallback, useEffect, useRef, useState } from "react";
import { isAbortError, toApiError, type ApiError } from "../api/client";

export interface QueryState<T> {
  /** Данные только для текущего ключа: данные другого объекта не показываются. */
  data: T | undefined;
  error: ApiError | undefined;
  /** Идёт первая загрузка для текущего ключа. */
  loading: boolean;
  /** Идёт повторная загрузка (данные текущего ключа уже есть). */
  refreshing: boolean;
  reload: () => void;
  /**
   * Номер последнего успешно завершённого запроса (номера растут в порядке начала запросов).
   * Вместе с mark() позволяет проверить, что получен ответ на запрос, начатый после события.
   */
  syncedSeq: number;
  /** Номер последнего начатого запроса: ответ считается актуальным, если syncedSeq > mark(). */
  mark: () => number;
}

interface Settled<T> {
  key: string;
  nonce: number;
  data: T | undefined;
  error: ApiError | undefined;
  syncedSeq: number;
}

export interface QueryOptions<T> {
  /** Интервал следующего опроса по полученным данным; null — опрос не нужен. */
  pollMs?: (data: T) => number | null;
}

/**
 * Чтение данных API по ключу. При смене ключа или размонтировании запрос отменяется, ответы
 * устаревших запросов отбрасываются. Опрос — последовательный (следующий запрос только после
 * завершения предыдущего), без наложения запросов; прекращается, когда pollMs возвращает null.
 * Ключ null — запрос не выполняется.
 */
export function useApiQuery<T>(
  key: string | null,
  fetcher: (signal: AbortSignal) => Promise<T>,
  options: QueryOptions<T> = {},
): QueryState<T> {
  const [settled, setSettled] = useState<Settled<T> | null>(null);
  const [nonce, setNonce] = useState(0);
  const startedRef = useRef(0);
  const fetcherRef = useRef(fetcher);
  const pollRef = useRef(options.pollMs);
  useEffect(() => {
    fetcherRef.current = fetcher;
    pollRef.current = options.pollMs;
  });

  useEffect(() => {
    if (key === null) return undefined;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    let last: T | undefined;
    const schedule = () => {
      const next = last === undefined ? null : (pollRef.current?.(last) ?? null);
      if (next !== null && !controller.signal.aborted) timer = setTimeout(run, next);
    };
    const run = async () => {
      startedRef.current += 1;
      const seq = startedRef.current;
      try {
        const data = await fetcherRef.current(controller.signal);
        if (controller.signal.aborted) return;
        last = data;
        setSettled({ key, nonce, data, error: undefined, syncedSeq: seq });
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) return;
        const apiError = toApiError(error);
        setSettled((prev) => ({
          key,
          nonce,
          data: prev?.key === key ? prev.data : undefined,
          error: apiError,
          syncedSeq: prev?.key === key ? prev.syncedSeq : 0,
        }));
      }
      schedule();
    };
    void run();
    return () => {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    };
  }, [key, nonce]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const mark = useCallback(() => startedRef.current, []);
  const current = settled !== null && settled.key === key ? settled : null;
  const fresh = current !== null && current.nonce === nonce;
  return {
    data: current?.data,
    error: fresh ? current.error : undefined,
    loading: key !== null && current?.data === undefined && !fresh,
    refreshing: key !== null && !fresh && current?.data !== undefined,
    reload,
    syncedSeq: current?.syncedSeq ?? 0,
    mark,
  };
}
