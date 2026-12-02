"""Точка входа FastAPI-приложения.

`create_app()` собирает приложение: настройки, БД, исполнитель (по умолчанию — «недоступен»,
T-014/T-015), супервизор выполнения, сервис аудитов, маршруты `/v1`, обработчики ошибок и защиту
изменяющих запросов. Исполнитель и настройки передаются явно (dependency injection) — так тесты
подставляют тестовый исполнитель.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

from nulltrace import __version__
from nulltrace.api.errors import install_error_handlers
from nulltrace.api.routes import router as v1_router
from nulltrace.api.security import OriginProtectionMiddleware
from nulltrace.audits.executor import AuditExecutor, UnavailableExecutor
from nulltrace.audits.runner import AuditRunner
from nulltrace.audits.service import AuditService
from nulltrace.config import Settings, load_settings
from nulltrace.db.engine import make_engine, make_session_factory

log = logging.getLogger("nulltrace")


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


def create_app(settings: Settings | None = None, executor: AuditExecutor | None = None) -> FastAPI:
    settings = settings or load_settings()
    engine = make_engine(settings.database_url)  # соединение открывается лениво
    factory = make_session_factory(engine)
    runner = AuditRunner(executor or UnavailableExecutor(), factory, settings.audit_timeout_s)
    service = AuditService(factory, runner)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        report = service.recover_after_restart()
        if report.interrupted or report.unconfirmed:
            log.warning(
                "recovery: interrupted=%d unconfirmed=%d", report.interrupted, report.unconfirmed
            )
        yield
        engine.dispose()

    app = FastAPI(title="NULLTRACE", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.audit_service = service

    app.add_middleware(
        OriginProtectionMiddleware,
        trusted_origins=settings.trusted_origins,
        allowed_hosts=settings.allowed_hosts,
    )
    install_error_handlers(app)

    @app.get("/health", response_model=HealthResponse, tags=["service"])
    def health() -> HealthResponse:
        return HealthResponse(status="ok", service="nulltrace-backend", version=__version__)

    app.include_router(v1_router)
    return app


def app_factory() -> FastAPI:
    """Фабрика для uvicorn (`--factory`).

    Настройки читаются при запуске процесса, а не при импорте модуля.
    """
    return create_app()
