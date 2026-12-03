import { useMemo } from "react";
import { api, collectAll } from "../api/endpoints";
import type { Target } from "../types/api";
import { useApiQuery } from "./useApiQuery";

/** Справочник целей (для подписей и выбора). Полная выборка по страницам с ограничением. */
export function useTargets(refreshKey = 0) {
  const query = useApiQuery(`targets-all#${refreshKey}`, (signal) =>
    collectAll((limit, offset, s) => api.targets(limit, offset, s), signal),
  );
  const byId = useMemo(
    () => new Map<string, Target>((query.data?.items ?? []).map((t) => [t.id, t])),
    [query.data],
  );
  return { ...query, byId };
}
