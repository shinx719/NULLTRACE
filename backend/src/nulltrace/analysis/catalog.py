"""Проверенный каталог пассивных правил ZAP (T-015, D-019).

Заголовки находок берутся **только** из этого каталога, а не из ответов движка: свободный текст ZAP
(`name`, `description`, `evidence`, `other`, `solution` и т. п.) за пределы лаборатории не
передаётся. Каталог — `zap_passive_rules.json`, получен из `pscan/view/scanners` образа `lab/zap`
(56 правил) и закоммичен после проверки. Каждое название дополнительно проверяется по строгому
шаблону при загрузке.

Рекомендация по устранению — фиксированный текст со ссылкой на страницу правила в документации ZAP
(адрес строится из проверенного `alertRef`). Для правила вне каталога заголовок строится из
проверенного идентификатора.
"""

from __future__ import annotations

import hashlib
import json
import re
from functools import cache
from importlib import resources

from nulltrace.audits.executor import ObservedFinding

CATALOG_FILE = "zap_passive_rules.json"
FINGERPRINT_VERSION = "zap:v1:"
TITLE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ()/.,:'\"_-]{0,199}")
PLUGIN_ID_RE = re.compile(r"[1-9][0-9]{0,9}")
RULE_REF_RE = re.compile(r"[1-9][0-9]{0,9}(-[1-9][0-9]{0,3})?")


class CatalogError(Exception):
    """Каталог правил повреждён — результаты не сохраняются."""


@cache
def passive_rules() -> dict[int, str]:
    raw = resources.files("nulltrace.analysis").joinpath(CATALOG_FILE).read_text(encoding="utf-8")
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise CatalogError("schema")
    rules = data.get("rules")
    if not isinstance(rules, dict) or not rules:
        raise CatalogError("rules")
    out: dict[int, str] = {}
    for key, name in rules.items():
        if not PLUGIN_ID_RE.fullmatch(key) or not isinstance(name, str):
            raise CatalogError("rule")
        if not TITLE_RE.fullmatch(name):
            raise CatalogError("rule name")
        out[int(key)] = name
    return out


def title_for(finding: ObservedFinding) -> str:
    name = passive_rules().get(finding.plugin_id)
    if name is None:
        return f"ZAP passive rule {finding.plugin_id}"
    return name


def remediation_for(finding: ObservedFinding) -> str:
    if not RULE_REF_RE.fullmatch(finding.rule_ref):
        raise CatalogError("rule ref")
    return (
        "Проверьте конфигурацию учебного приложения по описанию правила пассивного анализа ZAP: "
        f"https://www.zaproxy.org/docs/alerts/{finding.rule_ref}/"
    )


def fingerprint_for(finding: ObservedFinding) -> str:
    """Предварительный ключ находки: правило + endpoint (метод и путь).

    Полная нормализация и дедупликация — T-016. Длина 71 ≤ 128 (ограничение `finding`).
    """
    key = f"{finding.rule_ref}|{finding.endpoint.method.value}|{finding.endpoint.path}"
    return FINGERPRINT_VERSION + hashlib.sha256(key.encode()).hexdigest()
