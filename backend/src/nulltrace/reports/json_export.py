"""Машиночитаемый экспорт отчёта (REQ-032, D-023).

JSON — сериализация единой модели отчёта: UTF-8, `schema_version`, `report_type`, метаданные,
версии алгоритмов, агрегированные метрики, полный набор нормализованных результатов и
предупреждения интерпретации. Сырых данных движка нет: их нет в модели. NaN и бесконечность
отклоняются моделью (`allow_inf_nan=False`).

Схема — `docs/schemas/nulltrace-report-1.schema.json` (JSON Schema, генерируется из модели;
тест проверяет совпадение файла с моделью).
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import TypeAdapter

from nulltrace.reports.report_schemas import AuditReport, ComparisonReport, Report

_ADAPTER: TypeAdapter[AuditReport | ComparisonReport] = TypeAdapter(Report)


def render_json(report: AuditReport | ComparisonReport) -> bytes:
    return report.model_dump_json(indent=2).encode("utf-8")


def parse_json(data: bytes | str) -> AuditReport | ComparisonReport:
    """Проверка экспорта по модели схемы (используется тестами и для проверки выгрузок)."""
    return _ADAPTER.validate_json(data)


def report_json_schema() -> dict[str, Any]:
    schema = _ADAPTER.json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["title"] = "NULLTRACE report (nulltrace-report/1)"
    return schema


def report_json_schema_text() -> str:
    return json.dumps(report_json_schema(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
