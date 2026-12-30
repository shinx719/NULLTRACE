"""Точка входа FastAPI-приложения.

`create_app()` собирает приложение: настройки, БД, исполнители (по умолчанию — «недоступен»;
`NULLTRACE_EXECUTOR=lab` — lab-runner, T-015; `web` — web-executor, протокол v2, T-027;
`ExecutorRouter` — по типу цели), супервизор выполнения, сервис аудитов,
маршруты `/v1`, обработчики ошибок и защиту API. Исполнитель и настройки передаются явно
(dependency injection) — так тесты подставляют тестовый исполнитель.

Жизненный цикл (lifespan):
1. Блокировка управляющего процесса (`core.process_lock`) берётся **до** восстановления.
   Если её держит другой процесс, запуск приложения прерывается: второй экземпляр не трогает
   RUNNING-аудиты первого (A1). MVP — один управляющий процесс и один worker.
2. Восстановление RUNNING после аварийного завершения, затем приём запусков аудитов.
3. Остановка: новые запуски запрещаются, активному заданию отправляется запрос остановки,
   и приложение ждёт подтверждения до `stop_grace_s` активного исполнителя (T-027 §8; режим
   `unavailable` — наибольшее из двух). Блокировка
   снимается только после безопасного завершения. Если остановка не подтверждена, аудит остаётся
   RUNNING (без ложного итога), а блокировка держится до конца процесса и снимается ОС при его
   завершении (A7).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Literal

from fastapi import FastAPI
from nulltrace_webcore.seal import TTL_S as SEAL_TTL_S
from pydantic import BaseModel

from nulltrace import __version__
from nulltrace.api.comparison_routes import router as comparison_router
from nulltrace.api.errors import install_error_handlers
from nulltrace.api.report_routes import router as report_router
from nulltrace.api.routes import router as v1_router
from nulltrace.api.scope_routes import router as scope_router
from nulltrace.api.security import ApiGuardMiddleware
from nulltrace.api.site_routes import router as site_router
from nulltrace.audits.executor import AuditExecutor, UnavailableExecutor
from nulltrace.audits.results import ResultsService
from nulltrace.audits.router import ExecutorRouter
from nulltrace.audits.runner import AuditRunner
from nulltrace.audits.service import AuditService
from nulltrace.comparisons.service import ComparisonService
from nulltrace.config import Settings, load_settings
from nulltrace.core.logging_setup import configure_logging
from nulltrace.core.process_lock import ControllerLock, lock_path_for_database
from nulltrace.db.engine import make_engine, make_session_factory
from nulltrace.db.location import canonical_sqlite_url, resolve_sqlite_database
from nulltrace.lab.runner_client import LabRunnerExecutor, RunnerClient, UnixSocketTransport
from nulltrace.reports.service import ReportService
from nulltrace.web.executor import UnavailableWebExecutor, WebAuditExecutor
from nulltrace.web.manifest import ManifestRegistry
from nulltrace.web.sites import SiteRegistry, SiteService
from nulltrace.web.socket_executor import SocketWebExecutor

log = logging.getLogger("nulltrace")


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


def _default_executor(settings: Settings) -> AuditExecutor:
    if settings.executor == "lab":
        return LabRunnerExecutor(RunnerClient(UnixSocketTransport()))
    return UnavailableExecutor()  # в режиме web лабораторный исполнитель недоступен (T-027 §8)


def _default_web_executor(settings: Settings) -> WebAuditExecutor:
    if settings.executor == "web":
        return SocketWebExecutor(socket_path=settings.web_executor_socket)
    return UnavailableWebExecutor()


def create_app(
    settings: Settings | None = None,
    executor: AuditExecutor | None = None,
    web_executor: WebAuditExecutor | None = None,
) -> FastAPI:
    settings = settings or load_settings()
    # B1: один канонический путь к файлу БД для движка и для блокировки. Неподдерживаемый URL
    # (память, URI-режим, параметры) отклоняется здесь, при старте.
    database_path = resolve_sqlite_database(settings.database_url)
    engine = make_engine(canonical_sqlite_url(database_path))  # соединение открывается лениво
    factory = make_session_factory(engine)
    router = ExecutorRouter(
        settings.executor,
        executor or _default_executor(settings),
        web_executor or _default_web_executor(settings),
    )
    runner = AuditRunner(
        router.lab,
        factory,
        settings.audit_timeout_s,
        web_executor=router.web,
        web_seal_s=float(SEAL_TTL_S),
    )
    # Манифесты стендов загружаются при старте (всё-или-ничего): ошибка — отказ запуска.
    manifests = (
        ManifestRegistry.from_directory(settings.web_manifests_dir)
        if settings.web_manifests_dir is not None
        else ManifestRegistry()
    )
    # Внешние сайты (T-036): только регистрация и разрешение; исполнителя для них нет.
    sites = (
        SiteRegistry.from_directory(settings.site_manifests_dir)
        if settings.site_manifests_dir is not None
        else SiteRegistry()
    )
    service = AuditService(factory, runner, manifests, router)
    controller_lock = ControllerLock(lock_path_for_database(settings.database_url))

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        controller_lock.acquire()  # ControllerLockError → запуск прерывается
        try:
            report = service.recover_after_restart()
            if report.interrupted or report.unconfirmed or report.blocked:
                log.warning(
                    "recovery: interrupted=%d unconfirmed=%d blocked=%d",
                    report.interrupted,
                    report.unconfirmed,
                    report.blocked,
                )
            service.controller_ready = True
            yield
        finally:
            service.controller_ready = False
            # T-027 §8: значение активного исполнителя (режим unavailable — наибольшее из двух).
            grace = router.stop_grace_s
            confirmed = runner.shutdown(grace)
            if confirmed:
                controller_lock.release()
                engine.dispose()
            else:
                log.error(
                    "shutdown: audit stop not confirmed; controller lock kept until process exit"
                )

    app = FastAPI(title="NULLTRACE", version=__version__, lifespan=lifespan)
    app.state.settings = settings
    app.state.audit_service = service
    app.state.site_service = SiteService(factory, sites)
    results_service = ResultsService(factory)
    comparison_service = ComparisonService(factory)
    app.state.results_service = results_service
    app.state.comparison_service = comparison_service
    app.state.report_service = ReportService(factory, results_service, comparison_service)
    app.state.controller_lock = controller_lock

    install_error_handlers(app)
    app.add_middleware(
        ApiGuardMiddleware,
        trusted_origins=settings.trusted_origins,
        allowed_hosts=settings.allowed_hosts,
    )

    @app.get("/health", response_model=HealthResponse, tags=["service"])
    def health() -> HealthResponse:
        return HealthResponse(status="ok", service="nulltrace-backend", version=__version__)

    app.include_router(v1_router)
    app.include_router(scope_router)
    app.include_router(site_router)
    app.include_router(comparison_router)
    app.include_router(report_router)
    return app


def app_factory() -> FastAPI:
    """Фабрика для uvicorn (`--factory`).

    Настройки читаются при запуске процесса, а не при импорте модуля. Здесь же подключается
    вывод журналов `nulltrace.*` в stderr (B2).
    """
    configure_logging()
    return create_app()
