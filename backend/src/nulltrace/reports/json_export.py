"""Машиночитаемый экспорт отчёта (REQ-032, D-023).

JSON — сериализация единой модели отчёта: UTF-8, `schema_version`, `report_type`, метаданные,
версии алгоритмов, агрегированные метрики, полный набор нормализованных результатов и
предупреждения интерпретации. Сырых данных движка нет: их нет в модели. NaN и бесконечность
отклоняются моделью (`allow_inf_nan=False`).

Схемы — `docs/schemas/nulltrace-report-1.schema.json` (учебные аудиты) и
`nulltrace-report-2.schema.json` (веб-аудиты, T-031): JSON Schema, генерируются из моделей; тест
проверяет совпадение файлов с моделями.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import TypeAdapter

from nulltrace.reports.report_schemas import (
    REPORT_SCHEMA_VERSION,
    REPORT_SCHEMA_VERSION_WEB,
    AuditReport,
    AuditReportCore,
    ComparisonReport,
    ComparisonReportCore,
    Report,
    WebAuditReport,
    WebComparisonReport,
    WebReport,
)

_ADAPTER: TypeAdapter[AuditReport | ComparisonReport] = TypeAdapter(Report)
_WEB_ADAPTER: TypeAdapter[WebAuditReport | WebComparisonReport] = TypeAdapter(WebReport)


def render_json(report: AuditReportCore | ComparisonReportCore) -> bytes:
    return report.model_dump_json(indent=2).encode("utf-8")


def parse_json(data: bytes | str) -> AuditReport | ComparisonReport:
    """Проверка экспорта по модели схемы (используется тестами и для проверки выгрузок)."""
    return _ADAPTER.validate_json(data)


def parse_web_json(data: bytes | str) -> WebAuditReport | WebComparisonReport:
    """То же для `nulltrace-report/2`."""
    return _WEB_ADAPTER.validate_json(data)


def report_json_schema(web: bool = False) -> dict[str, Any]:
    schema = _WEB_ADAPTER.json_schema() if web else _ADAPTER.json_schema()
    version = REPORT_SCHEMA_VERSION_WEB if web else REPORT_SCHEMA_VERSION
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = f"NULLTRACE report ({version})"
    return schema


def report_json_schema_text(web: bool = False) -> str:
    schema = report_json_schema(web)
    return json.dumps(schema, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
