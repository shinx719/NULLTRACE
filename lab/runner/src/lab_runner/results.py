"""Передача наблюдений анализа ограниченными порциями (T-015).

Управляющее сообщение протокола не больше 4 КиБ (D-018), поэтому наблюдения передаются страницами:
`result` содержит сводку (`endpoints`, `findings`, `pages`, `digest`), операция `observations`
возвращает страницу по номеру. Клиент проверяет audit_id, экземпляр, номер и число страниц,
общий размер и SHA-256 всех элементов в порядке страниц.

Элементы (только идентификаторы, перечисления, числа и разрешённые пути):
- endpoint: `{"t": "E", "m": метод, "p": путь, "s": код}`;
- находка: `{"t": "F", "r": alertRef, "pl": pluginId, "rk": риск, "cf": уверенность,
  "cwe": CWE|null, "m": метод, "p": путь, "s": код}`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from lab_runner.zap import EndpointObs, FindingObs, Observations

PAGE_BUDGET_BYTES = 3000  # элементы страницы; остальное сообщения — служебные поля


def _endpoint_item(e: EndpointObs) -> dict[str, Any]:
    return {"t": "E", "m": e.method, "p": e.path, "s": e.status}


def _finding_item(f: FindingObs) -> dict[str, Any]:
    return {
        "t": "F",
        "r": f.rule_ref,
        "pl": f.plugin_id,
        "rk": f.risk,
        "cf": f.confidence,
        "cwe": f.cwe,
        "m": f.endpoint.method,
        "p": f.endpoint.path,
        "s": f.endpoint.status,
    }


def canonical(item: dict[str, Any]) -> bytes:
    return json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


@dataclass(frozen=True, slots=True)
class Paged:
    pages: tuple[tuple[dict[str, Any], ...], ...]
    endpoints: int
    findings: int
    digest: str

    def summary(self) -> dict[str, Any]:
        return {
            "endpoints": self.endpoints,
            "findings": self.findings,
            "pages": len(self.pages),
            "digest": self.digest,
        }


def paginate(obs: Observations) -> Paged:
    items = [_endpoint_item(e) for e in obs.endpoints] + [_finding_item(f) for f in obs.findings]
    digest = hashlib.sha256()
    pages: list[tuple[dict[str, Any], ...]] = []
    current: list[dict[str, Any]] = []
    size = 0
    for item in items:
        raw = canonical(item)
        digest.update(raw + b"\n")
        if current and size + len(raw) + 1 > PAGE_BUDGET_BYTES:
            pages.append(tuple(current))
            current, size = [], 0
        current.append(item)
        size += len(raw) + 1
    if current or not pages:
        pages.append(tuple(current))
    return Paged(tuple(pages), len(obs.endpoints), len(obs.findings), digest.hexdigest())
