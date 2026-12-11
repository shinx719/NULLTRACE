# NULLTRACE gate (T-028 §28.7): однократное обращение к стенду по разрешению исполнителя, учёт.
# Только стандартная библиотека Python (+ nulltrace-webcore: строгий JSON). Контекст сборки — каталог web/;
# список файлов контекста — Dockerfile.dockerignore (секреты и подтверждения областей в контекст не попадают).
# Изолированная служба: в области не используется до отдельного checkpoint (§28.7.8 п. 4–7).
FROM ghcr.io/astral-sh/uv:0.13.6@sha256:af22a52f5eafef3d78e551599d405c02df61919d18028f0cea8eda93bc9986d0 AS uv

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv
COPY core/pyproject.toml core/README.md /src/core/
COPY core/src /src/core/src
WORKDIR /src/gate
COPY gate/pyproject.toml gate/uv.lock gate/README.md ./
COPY gate/src ./src
RUN uv sync --locked --no-dev --no-editable

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS runtime
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
# Непривилегированный пользователь; секрет gate_key монтируется только для чтения (/run/secrets/gate_key).
RUN groupadd --system --gid 10030 gate \
 && useradd --system --uid 10031 --gid 10030 --no-create-home --shell /usr/sbin/nologin gate
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 10031:10030
CMD ["nulltrace-gate"]
