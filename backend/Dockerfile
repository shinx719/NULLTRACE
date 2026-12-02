# NULLTRACE backend — образ каркаса T-009.
# Зависимости ставятся строго из uv.lock. Процесс работает от непривилегированного пользователя.
FROM ghcr.io/astral-sh/uv:0.13.6 AS uv

FROM python:3.12-slim AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim AS runtime
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
 && install -d -m 0700 -o 10001 -g 10001 /data
COPY --from=build /opt/venv /opt/venv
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
