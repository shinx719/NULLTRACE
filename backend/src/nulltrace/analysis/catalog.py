"""Проверенный каталог пассивных правил ZAP (T-015, D-019).

Заголовки находок берутся **только** из этого каталога, а не из ответов движка: свободный текст ZAP
(`name`, `description`, `evidence`, `other`, `solution` и т. п.) за пределы лаборатории не
передаётся. Каталог — `zap_passive_rules.json`, получен из `pscan/view/scanners` образа `lab/zap`
(56 правил) и закоммичен после проверки. Каждое название дополнительно проверяется по строгому
шаблону при загрузке.

Рекомендация по устранению (T-016, D-020): для правил, обнаруженных на учебном стенде (`10020-1`,
`10021`, `10038-1`, `10202`), — проверенный текст с конкретным способом устранения и проверки; для
остальных — общий текст. Каждая рекомендация оговаривает, что пассивная находка — признак в ответе,
а не доказанная эксплуатируемая уязвимость, и содержит ссылку на страницу правила в документации ZAP
(адрес строится из проверенного `alertRef`). Текст ответа движка в рекомендации не попадает. Для
правила вне каталога заголовок строится из проверенного идентификатора.
"""

from __future__ import annotations

import json
import re
from functools import cache
from importlib import resources

from nulltrace.analysis.fingerprint import ZAP_PREFIX, fingerprint
from nulltrace.audits.executor import ObservedFinding

CATALOG_FILE = "zap_passive_rules.json"
FINGERPRINT_VERSION = ZAP_PREFIX  # совместимость с T-015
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


PASSIVE_NOTE = (
    "Пассивная находка: признак в ответе приложения, а не доказанная эксплуатируемая уязвимость."
)

# Проверенные рекомендации для правил, обнаруженных на учебном стенде (T-016).
REMEDIATIONS: dict[str, str] = {
    "10020-1": (
        "Ответ не запрещает встраивание страницы во фрейм другого сайта (clickjacking). Задайте "
        "для всех HTML-ответов заголовок Content-Security-Policy с директивой "
        "frame-ancestors 'none' "
        "(или 'self', если встраивание в пределах сайта необходимо); для старых браузеров "
        "дополнительно X-Frame-Options: DENY (или SAMEORIGIN). Проверка: заголовок присутствует в "
        "ответах всех страниц, повторный пассивный анализ не сообщает правило."
    ),
    "10021": (
        "Ответ не содержит X-Content-Type-Options: nosniff, и браузер может определять тип "
        "содержимого сам (MIME sniffing). Добавьте заголовок X-Content-Type-Options: nosniff ко "
        "всем ответам и задавайте точный Content-Type с кодировкой. Проверка: заголовок "
        "присутствует во всех ответах, включая ошибки и статические файлы."
    ),
    "10038-1": (
        "Заголовок Content-Security-Policy не задан, браузер не ограничивает источники скриптов, "
        "стилей и фреймов. Задайте ограничительную политику, например: default-src 'self'; "
        "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'. "
        "Новую политику проверяйте сначала в режиме Content-Security-Policy-Report-Only. "
        "Проверка: заголовок присутствует в HTML-ответах, приложение работает без нарушений "
        "политики."
    ),
    "10202": (
        "HTML-форма не содержит анти-CSRF токена, распознаваемого правилом. Для форм, изменяющих "
        "состояние, используйте непредсказуемый токен, привязанный к сессии и проверяемый "
        "сервером, и cookie сессии с атрибутом SameSite. Правило не проверяет, эксплуатируема "
        "ли форма: "
        "форма входа и защита SameSite=Strict требуют оценки вручную. Проверка: запрос без "
        "корректного токена отклоняется сервером."
    ),
}


def _reference(rule_ref: str) -> str:
    return f"Описание правила: https://www.zaproxy.org/docs/alerts/{rule_ref}/"


def remediation_for(finding: ObservedFinding) -> str:
    if not RULE_REF_RE.fullmatch(finding.rule_ref):
        raise CatalogError("rule ref")
    text = REMEDIATIONS.get(
        finding.rule_ref,
        "Проверьте конфигурацию учебного приложения по описанию правила пассивного анализа ZAP.",
    )
    return f"{text} {PASSIVE_NOTE} {_reference(finding.rule_ref)}"


def fingerprint_for(finding: ObservedFinding) -> str:
    """Fingerprint v1: `zap:v1:sha256(alertRef|method|path)` (D-020, совместим с T-015)."""
    if not RULE_REF_RE.fullmatch(finding.rule_ref):
        raise CatalogError("rule ref")
    return fingerprint(
        finding.engine, finding.rule_ref, finding.endpoint.method.value, finding.endpoint.path
    )
