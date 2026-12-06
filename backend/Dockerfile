# NULLTRACE backend — образ каркаса T-009.
# Зависимости ставятся строго из uv.lock. Процесс работает от непривилегированного пользователя.
# Контекст сборки — корень репозитория (нужен общий пакет web/core, T-027); список файлов контекста —
# Dockerfile.dockerignore (только исходники backend и web/core).
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
COPY web/core/pyproject.toml web/core/README.md /web/core/
COPY web/core/src /web/core/src
WORKDIR /app
COPY backend/pyproject.toml backend/uv.lock backend/README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY backend/src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
# T-020 (D-024): обновления безопасности ОС поверх закреплённой базы — исправления, вышедшие после
# публикации базового образа (результаты сканирования — docs/release/SUPPLY_CHAIN.md).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && install -d -m 0700 -o 10001 -g 10001 /data \
 && install -d -m 2770 -o 10002 -g 10010 /run/nulltrace-lab
COPY --from=build /opt/venv /opt/venv
# /run/nulltrace-lab — точка монтирования volume сокета lab-runner (T-014, D-018): владелец и права
# совпадают с образом lab-runner, доступ backend — через группу 10010 (group_add в compose.lab.yaml).
# /data — единственный каталог для записи (SQLite). В Compose туда монтируется именованный volume,
# корневая ФС контейнера — read_only.
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NULLTRACE_DATA_DIR=/data
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]
# 0.0.0.0 — интерфейс внутри контейнера. На хосте порт публикуется только на 127.0.0.1 (см. compose.yaml).
# --no-access-log: журнал доступа Uvicorn пишет query-строки; вместо него — nulltrace.access без query.
CMD ["uvicorn", "--factory", "nulltrace.main:app_factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-access-log"]
