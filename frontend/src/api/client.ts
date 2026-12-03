// HTTP-клиент NULLTRACE: только same-origin запросы к /api, без хранения данных в браузере.
// Тела запросов и ответов не журналируются. Сообщения об ошибках формирует UI по коду ошибки:
// текст из ответа backend и введённые значения не показываются.

export const API_PREFIX = "/api";
export const DEFAULT_TIMEOUT_MS = 15_000;

export type ApiErrorKind = "http" | "network" | "timeout" | "invalid_response";

const CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;

/** Ошибка обращения к API. `code` и `reasons` — только машиночитаемые коды. */
export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number | null;
  readonly code: string | null;
  readonly reasons: readonly string[];

  constructor(kind: ApiErrorKind, status: number | null, code: string | null, reasons: string[]) {
    super(code ?? kind);
    this.name = "ApiError";
    this.kind = kind;
    this.status = status;
    this.code = code;
    this.reasons = reasons;
  }

  /** Исход изменяющего запроса неизвестен: состояние нужно перечитать с backend. */
  get ambiguous(): boolean {
    return (
      this.kind === "network" ||
      this.kind === "timeout" ||
      this.kind === "invalid_response" ||
      (this.status !== null &&
        this.status >= 500 &&
        this.code !== "EXECUTOR_UNAVAILABLE" &&
        this.code !== "CONTROLLER_NOT_READY" &&
        this.code !== "CONTROLLER_BLOCKED")
    );
  }
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  return new ApiError("network", null, null, []);
}

function safeCode(value: unknown): string | null {
  return typeof value === "string" && CODE_PATTERN.test(value) ? value : null;
}

/** Из тела ошибки берутся только код и типы причин (`details[].type`), прошедшие проверку формата. */
export function parseErrorBody(status: number, body: unknown): ApiError {
  let code: string | null = null;
  const reasons: string[] = [];
  if (typeof body === "object" && body !== null && "error" in body) {
    const err = (body as { error: unknown }).error;
    if (typeof err === "object" && err !== null) {
      code = safeCode((err as { code?: unknown }).code);
      const details = (err as { details?: unknown }).details;
      if (Array.isArray(details)) {
        for (const d of details.slice(0, 20)) {
          const type = safeCode(
            typeof d === "object" && d !== null ? (d as { type?: unknown }).type : null,
          );
          if (type !== null && !reasons.includes(type)) reasons.push(type);
        }
      }
    }
  }
  return new ApiError("http", status, code, reasons);
}

export type QueryValue = string | number | boolean | null | undefined | readonly string[];

export function buildQuery(query: Record<string, QueryValue> | undefined): string {
  if (!query) return "";
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined) continue;
    if (Array.isArray(value)) {
      for (const v of value) params.append(key, v);
    } else {
      params.append(key, String(value));
    }
  }
  const text = params.toString();
  return text ? `?${text}` : "";
}

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH";
  query?: Record<string, QueryValue>;
  body?: unknown;
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface ApiResponse<T> {
  status: number;
  data: T;
}

/**
 * Один запрос без автоматических повторов. Отмена вызывающей стороной пробрасывается как
 * AbortError (её игнорируют), тайм-аут — ApiError("timeout").
 */
export async function request<T>(
  path: string,
  options: RequestOptions = {},
): Promise<ApiResponse<T>> {
  const { method = "GET", query, body, signal, timeoutMs = DEFAULT_TIMEOUT_MS } = options;
  const timeout = AbortSignal.timeout(timeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}${buildQuery(query)}`, {
      method,
      headers:
        body === undefined
          ? { Accept: "application/json" }
          : {
              Accept: "application/json",
              "Content-Type": "application/json",
            },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: combined,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted) throw new ApiError("timeout", null, null, []);
    throw new ApiError("network", null, null, []);
  }
  let parsed: unknown = null;
  try {
    parsed = await response.json();
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted) throw new ApiError("timeout", response.status, null, []);
    if (response.ok) throw new ApiError("invalid_response", response.status, null, []);
  }
  if (!response.ok) throw parseErrorBody(response.status, parsed);
  if (typeof parsed !== "object" || parsed === null) {
    throw new ApiError("invalid_response", response.status, null, []);
  }
  return { status: response.status, data: parsed as T };
}

/** Тайм-аут формирования отчёта (PDF до ≈ 15 с по лимитам backend, D-023). */
export const REPORT_TIMEOUT_MS = 60_000;

/**
 * Загрузка файла (отчёта) без автоматических повторов. Успешный ответ — Blob (содержимое не
 * разбирается и не журналируется); ошибка — тот же безопасный разбор JSON-тела, что у `request`.
 */
export async function requestFile(
  path: string,
  options: Pick<RequestOptions, "query" | "signal" | "timeoutMs"> = {},
): Promise<Blob> {
  const { query, signal, timeoutMs = REPORT_TIMEOUT_MS } = options;
  const timeout = AbortSignal.timeout(timeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response: Response;
  try {
    response = await fetch(`${API_PREFIX}${path}${buildQuery(query)}`, {
      method: "GET",
      signal: combined,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted) throw new ApiError("timeout", null, null, []);
    throw new ApiError("network", null, null, []);
  }
  if (!response.ok) {
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      // тело ошибки не JSON — остаётся только HTTP-статус
    }
    throw parseErrorBody(response.status, parsed);
  }
  try {
    return await response.blob();
  } catch (error) {
    if (signal?.aborted) throw error;
    if (timeout.aborted) throw new ApiError("timeout", response.status, null, []);
    throw new ApiError("network", response.status, null, []);
  }
}
