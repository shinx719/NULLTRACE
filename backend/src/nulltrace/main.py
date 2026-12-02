"""Точка входа FastAPI-приложения.

Каркас T-009: только служебный health endpoint. Функционала сканирования здесь нет;
API сканера и модели данных определяются архитектурой (T-002).
"""

from typing import Literal

from fastapi import FastAPI
from pydantic import BaseModel

from nulltrace import __version__


class HealthResponse(BaseModel):
    status: Literal["ok"]
    service: str
    version: str


def create_app() -> FastAPI:
    app = FastAPI(title="NULLTRACE", version=__version__)

    @app.get("/health", response_model=HealthResponse, tags=["service"])
    def health() -> HealthResponse:
        return HealthResponse(status="ok", service="nulltrace-backend", version=__version__)

    return app


app = create_app()
