"""Маршруты отчётов (T-019, D-023).

`GET /v1/audits/{audit_id}/report?format=html|pdf|json[&download=true]`
`GET /v1/comparisons/{comparison_id}/report?format=html|pdf|json[&download=true]`

Отчёт формируется в памяти из сохранённых данных и не сохраняется. Заголовки ответа:
- `Content-Type` по формату; `Content-Disposition` — `inline` или `attachment` (при
  `download=true`) с именем `nulltrace-<тип>-report-<UUID>.<формат>`: фиксированный префикс и
  проверенный UUID, без названия цели или других введённых строк;
- `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`;
- HTML — CSP документа (только встроенный стиль по хэшу, без скриптов и загрузок); JSON —
  `default-src 'none'`.
Ошибки — единый формат API: 404, 409 (`RESULTS_NOT_AVAILABLE`, `COMPARISON_VERSION_UNSUPPORTED`,
`AUDITS_INCOMPATIBLE`), 422 (`VALIDATION_ERROR` — неизвестный формат, `REPORT_TOO_LARGE`),
429 (`REPORT_BUSY`).
"""

from __future__ import annotations

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, Response

from nulltrace.api.schemas import ErrorResponse
from nulltrace.reports.html import content_security_policy
from nulltrace.reports.service import RenderedReport, ReportFormat, ReportService

ERRORS: dict[int | str, dict[str, object]] = {
    code: {"model": ErrorResponse} for code in (403, 404, 409, 422, 429)
}

router = APIRouter(prefix="/v1", responses=ERRORS, tags=["reports"])

CONTENT: dict[int | str, dict[str, Any]] = {
    200: {
        "content": {
            "text/html": {},
            "application/pdf": {},
            "application/json": {},
        },
        "description": "Документ отчёта",
    }
}


def get_reports(request: Request) -> ReportService:
    service: ReportService = request.app.state.report_service
    return service


Reports = Annotated[ReportService, Depends(get_reports)]
Format = Annotated[ReportFormat, Query()]
Download = Annotated[bool, Query()]


def _response(report: RenderedReport, fmt: ReportFormat, download: bool) -> Response:
    disposition = "attachment" if download else "inline"
    headers = {
        "Content-Disposition": f'{disposition}; filename="{report.filename}"',
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if fmt is ReportFormat.HTML:
        headers["Content-Security-Policy"] = content_security_policy(header=True)
    elif fmt is ReportFormat.JSON:
        headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return Response(content=report.content, media_type=report.media_type, headers=headers)


@router.get("/audits/{audit_id}/report", response_class=Response, responses=CONTENT)
def get_audit_report(
    audit_id: uuid.UUID,
    reports: Reports,
    format: Format = ReportFormat.HTML,
    download: Download = False,
) -> Response:
    return _response(reports.render("audit", audit_id, format), format, download)


@router.get("/comparisons/{comparison_id}/report", response_class=Response, responses=CONTENT)
def get_comparison_report(
    comparison_id: uuid.UUID,
    reports: Reports,
    format: Format = ReportFormat.HTML,
    download: Download = False,
) -> Response:
    return _response(reports.render("comparison", comparison_id, format), format, download)
