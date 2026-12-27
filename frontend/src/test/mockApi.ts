// Подмена fetch для компонентных тестов: маршруты "METHOD /path" → ответ (или отложенный ответ).
import { vi } from "vitest";

export interface Call {
  method: string;
  path: string;
  query: URLSearchParams;
  body: unknown;
}

type Payload = { status: number; body: unknown; raw?: string; type?: string };
export type Reply = Payload | Promise<Payload>;
type Handler = (call: Call) => Reply | undefined;

export function json(status: number, body: unknown) {
  return { status, body };
}

/** Ответ-файл (например, отчёт): тело как есть, с заданным Content-Type. */
export function file(raw: string, type: string): Payload {
  return { status: 200, body: null, raw, type };
}

export function apiError(
  status: number,
  code: string,
  details?: { loc: unknown[]; type: string }[],
) {
  return json(status, { error: { code, message: "текст backend не показывается", details } });
}

/** Сетевая ошибка (соединение разорвано, ответ не получен). */
export function networkError(): Promise<{ status: number; body: unknown }> {
  return Promise.reject(new TypeError("Failed to fetch"));
}

/** Отложенный ответ: тест сам решает, когда его вернуть. */
export function deferred() {
  let resolve!: (v: { status: number; body: unknown }) => void;
  const promise = new Promise<{ status: number; body: unknown }>((r) => (resolve = r));
  return { promise, resolve };
}

export function mockApi(routes: Record<string, Handler | Reply>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://127.0.0.1:5173");
    const method = init?.method ?? "GET";
    const path = url.pathname.replace(/^\/api/, "");
    const call: Call = {
      method,
      path,
      query: url.searchParams,
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
    };
    calls.push(call);
    // Страница целей всегда запрашивает стенды; по умолчанию манифестов нет.
    const route =
      routes[`${method} ${path}`] ??
      (method === "GET" && path === "/v1/web-stands" ? (json(200, []) as Payload) : undefined);
    const reply = typeof route === "function" ? route(call) : route;
    if (reply === undefined) throw new Error(`unexpected request ${method} ${path}`);
    const signal = init?.signal;
    const abort = new Promise<never>((_, reject) => {
      if (signal?.aborted) reject(new DOMException("aborted", "AbortError"));
      signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
    });
    const { status, body, raw, type } = await Promise.race([Promise.resolve(reply), abort]);
    return new Response(raw ?? JSON.stringify(body), {
      status,
      headers: { "Content-Type": type ?? "application/json" },
    });
  });
  vi.stubGlobal("fetch", fetchMock);
  return {
    calls,
    count: (method: string, path: string) =>
      calls.filter((c) => c.method === method && c.path === path).length,
  };
}
