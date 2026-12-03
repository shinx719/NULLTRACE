import { useCallback } from "react";
import { useSearchParams } from "react-router";

/** Параметры страницы (вкладка, фильтры, смещение) хранятся в URL: перезагрузка их сохраняет. */
export function useSearchState() {
  const [params, setParams] = useSearchParams();

  const getAll = useCallback(
    <V extends string>(name: string, allowed: readonly V[]): V[] =>
      params.getAll(name).filter((v): v is V => (allowed as readonly string[]).includes(v)),
    [params],
  );

  const getOne = useCallback(
    <V extends string>(name: string, allowed: readonly V[], fallback: V): V => {
      const v = params.get(name);
      return v !== null && (allowed as readonly string[]).includes(v) ? (v as V) : fallback;
    },
    [params],
  );

  const getOffset = useCallback(
    (name = "offset"): number => {
      const n = Number(params.get(name));
      return Number.isInteger(n) && n >= 0 && n <= 100_000 ? n : 0;
    },
    [params],
  );

  const update = useCallback(
    (changes: Record<string, string | readonly string[] | null>) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(changes)) {
            next.delete(k);
            if (v === null) continue;
            if (Array.isArray(v)) for (const item of v) next.append(k, item);
            else if (v !== "") next.set(k, v as string);
          }
          return next;
        },
        { replace: true },
      );
    },
    [setParams],
  );

  return { params, getAll, getOne, getOffset, update };
}
