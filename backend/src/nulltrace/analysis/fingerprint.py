"""Fingerprint v1 логической находки (D-020; совместим с T-015).

    zap:v1:sha256(alertRef|METHOD|path)

В ключ входят только проверенные значения: идентификатор правила (`alertRef`), метод и путь
endpoint. Не входят: audit_id, время, код ответа, severity, confidence, случайные идентификаторы и
свободный текст. Поэтому одна и та же находка на одном endpoint с разными кодами ответа (200 и 401)
— одна логическая находка, а разные `alertRef` одного `pluginId` — разные находки.
"""

from __future__ import annotations

import hashlib

ZAP_ENGINE = "zap"
ZAP_PREFIX = "zap:v1:"
FINGERPRINT_MAX = 128


class FingerprintError(ValueError):
    """Неподдерживаемый движок: fingerprint для него не определён."""


def fingerprint(engine: str, rule_ref: str, method: str, path: str) -> str:
    """Значения должны быть уже проверены нормализатором (правило, метод, путь)."""
    if engine != ZAP_ENGINE:
        raise FingerprintError("engine")
    key = f"{rule_ref}|{method}|{path}"
    value = ZAP_PREFIX + hashlib.sha256(key.encode("ascii")).hexdigest()
    if len(value) > FINGERPRINT_MAX:  # pragma: no cover - 71 символ
        raise FingerprintError("length")
    return value
