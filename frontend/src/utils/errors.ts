import type { ApiError } from "../api/client";
import { t } from "../i18n";

/** Русскоязычное сообщение по коду ошибки API; текст из ответа backend не используется. */
export function errorMessage(error: ApiError): string {
  if (error.kind !== "http") return t.errors.kind[error.kind];
  if (error.code !== null && error.code in t.errors.byCode)
    return t.errors.byCode[error.code] ?? "";
  if (error.status !== null && error.status in t.errors.byStatus) {
    return t.errors.byStatus[error.status] ?? "";
  }
  return t.errors.unknown;
}

export function reasonText(reason: string): string {
  return t.errors.reasons[reason] ?? reason;
}

export function auditCodeText(code: string): string {
  return t.errors.auditCodes[code] ?? code;
}
